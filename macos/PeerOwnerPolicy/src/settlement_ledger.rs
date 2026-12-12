//! Write-once request-keyed settlement storage for a trusted owner.
//! A caller MUST supply an independently provisioned, durable private
//! directory controlled exclusively by the privileged daemon (including
//! ancestors), hold the real cross-process fence and authenticate the
//! canonical record before insertion. This is not a listener, an owner
//! authorization check, or a roster transaction. No deletion or retry API.
//! A crash can leave a partial file. Its presence permanently blocks fresh
//! issuance for that request; recovery must investigate it, never repair or
//! replace it here.

use crate::{nonzero, Id};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"SAS1";
const HEADER: usize = 4 + 16 + 4;
pub const MAX_SETTLEMENT_RECORD: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    InvalidDirectory, InvalidRecord, Occupied, Io, ChangedReadback, WrongPhase,
}

/// Does not provision, chmod, follow a final symlink, or delete any entry.
/// All path-based operations assume trusted immutable ancestors and a
/// real external exclusive mutation fence. No secret bytes are accepted
/// by contract; only canonical public settlement record bytes.
pub struct SettlementLedger {
    root: PathBuf,
}

impl SettlementLedger {
    pub fn open(root: &Path) -> Result<Self, LedgerError> {
        if !root.is_absolute() { return Err(LedgerError::InvalidDirectory); }
        let meta = fs::symlink_metadata(root).map_err(|_| LedgerError::InvalidDirectory)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o7777 != 0o700 {
            return Err(LedgerError::InvalidDirectory);
        }
        // Reject path aliases, including symlink ancestors. The privileged
        // provisioning owner must also enforce ownership/exclusive access.
        let canonical = fs::canonicalize(root).map_err(|_| LedgerError::InvalidDirectory)?;
        if canonical != root { return Err(LedgerError::InvalidDirectory); }
        Ok(Self { root: canonical })
    }

    /// Open the journal only when its directory is owned by the daemon UID.
    ///
    /// Production callers must pass the UID established from the installed
    /// service identity (normally 0), not a value derived from an incoming
    /// request. The caller must also hold the same process fence used for
    /// roster mutation and validate the directory's ancestors through that
    /// fence; this check does not replace either requirement.
    pub fn open_for_uid(root: &Path, expected_uid: u32) -> Result<Self, LedgerError> {
        let ledger = Self::open(root)?;
        let metadata = fs::symlink_metadata(&ledger.root).map_err(|_| LedgerError::InvalidDirectory)?;
        if !metadata.file_type().is_dir() || metadata.uid() != expected_uid
            || metadata.permissions().mode() & 0o7777 != 0o700
        {
            return Err(LedgerError::InvalidDirectory);
        }
        Ok(ledger)
    }

    fn path(&self, request: Id) -> Result<PathBuf, LedgerError> {
        if !nonzero(&request) { return Err(LedgerError::InvalidRecord); }
        let name: String = request.iter().map(|b| format!("{b:02x}")).collect();
        Ok(self.root.join(format!("{name}.settled")))
    }

    fn frame(request: Id, record: &[u8]) -> Result<Vec<u8>, LedgerError> {
        if !nonzero(&request) || record.is_empty() || record.len() > MAX_SETTLEMENT_RECORD {
            return Err(LedgerError::InvalidRecord);
        }
        let mut frame = Vec::with_capacity(HEADER + record.len());
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&request);
        frame.extend_from_slice(&(record.len() as u32).to_be_bytes());
        frame.extend_from_slice(record);
        Ok(frame)
    }

    fn regular_private(meta: &fs::Metadata) -> bool {
        meta.is_file() && meta.nlink() == 1 && meta.permissions().mode() & 0o7777 == 0o600
    }

    /// Read-only observation. Missing is distinct from malformed or
    /// interrupted content. Neither a read nor a matching byte sequence is
    /// sufficient authority to emit another settlement.
    pub fn read(&self, request: Id) -> Result<Option<Vec<u8>>, LedgerError> {
        let path = self.path(request)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(LedgerError::Io),
        };
        if !Self::regular_private(&meta) { return Err(LedgerError::InvalidRecord); }
        // Parent is daemon-controlled and protected by the external fence.
        let file = File::open(path).map_err(|_| LedgerError::Io)?;
        let opened = file.metadata().map_err(|_| LedgerError::Io)?;
        if !Self::regular_private(&opened) || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(LedgerError::InvalidRecord);
        }
        let mut bytes = Vec::new();
        file.take((HEADER + MAX_SETTLEMENT_RECORD + 1) as u64)
            .read_to_end(&mut bytes).map_err(|_| LedgerError::Io)?;
        if bytes.len() < HEADER || &bytes[..4] != MAGIC || bytes[4..20] != request {
            return Err(LedgerError::InvalidRecord);
        }
        let length = u32::from_be_bytes(bytes[20..24].try_into().map_err(|_| LedgerError::InvalidRecord)?) as usize;
        if length == 0 || length > MAX_SETTLEMENT_RECORD || bytes.len() != HEADER + length {
            return Err(LedgerError::InvalidRecord);
        }
        Ok(Some(bytes.split_off(HEADER)))
    }

    /// Atomic create-new is the replay fence; never truncate or replace.
    /// File and directory sync plus exact readback precede success. An
    /// error after creation leaves the occupied entry for recovery, even
    /// if it is empty or partial. Caller must not reissue on any error.
    pub fn insert(&self, request: Id, record: &[u8]) -> Result<(), LedgerError> {
        let path = self.path(request)?;
        let bytes = Self::frame(request, record)?;
        let mut file = match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(LedgerError::Occupied),
            Err(_) => return Err(LedgerError::Io),
        };
        let meta = file.metadata().map_err(|_| LedgerError::Io)?;
        if !Self::regular_private(&meta) { return Err(LedgerError::InvalidRecord); }
        // Persist directory entry before payload so a crash during the
        // write is distinguishable from a missing record after startup.
        let directory = File::open(&self.root).map_err(|_| LedgerError::Io)?;
        directory.sync_all().map_err(|_| LedgerError::Io)?;
        file.write_all(&bytes).map_err(|_| LedgerError::Io)?;
        file.sync_all().map_err(|_| LedgerError::Io)?;
        directory.sync_all().map_err(|_| LedgerError::Io)?;
        drop(file);
        if self.read(request)?.as_deref() != Some(record) { return Err(LedgerError::ChangedReadback); }
        Ok(())
    }
}

/// Request-bound storage adapter for a single authenticated settlement.
/// The trusted worker must hold the real external fence for this entire
/// scope. Only a successful absence observation permits one insert attempt.
/// Any uncertain read/write permanently poisons this instance. A new scope
/// is recovery-only if an entry exists; it cannot overwrite or reissue.
pub struct RequestSettlementLedger {
    ledger: SettlementLedger,
    request: Id,
    state: RequestState,
    exact: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestState { Initial, Absent, Existing, Inserted, Poisoned }

impl RequestSettlementLedger {
    pub fn open(ledger: SettlementLedger, request: Id) -> Result<Self, LedgerError> {
        ledger.path(request)?;
        Ok(Self { ledger, request, state: RequestState::Initial, exact: None })
    }

    pub fn read(&mut self) -> Result<Option<Vec<u8>>, LedgerError> {
        if self.state == RequestState::Poisoned { return Err(LedgerError::WrongPhase); }
        let previous = self.state;
        self.state = RequestState::Poisoned;
        let value = self.ledger.read(self.request)?;
        if self.exact.as_ref().is_some_and(|exact| value.as_ref() != Some(exact)) {
            return Err(LedgerError::ChangedReadback);
        }
        self.state = match (previous, value.is_some()) {
            (RequestState::Initial, false) | (RequestState::Absent, false) => RequestState::Absent,
            (RequestState::Initial, true) | (RequestState::Absent, true) |
                (RequestState::Existing, true) => RequestState::Existing,
            (RequestState::Inserted, true) => RequestState::Inserted,
            _ => return Err(LedgerError::ChangedReadback),
        };
        self.exact = value.clone();
        Ok(value)
    }

    pub fn insert(&mut self, record: &[u8]) -> Result<(), LedgerError> {
        if self.state != RequestState::Absent {
            let error = if self.state == RequestState::Existing || self.state == RequestState::Inserted {
                LedgerError::Occupied
            } else { LedgerError::WrongPhase };
            self.state = RequestState::Poisoned;
            return Err(error);
        }
        // Consume before any I/O; uncertain completion cannot reopen the
        // same scope. The actual owner must quarantine on any error.
        self.state = RequestState::Poisoned;
        self.ledger.insert(self.request, record)?;
        self.exact = Some(record.to_vec());
        self.state = RequestState::Inserted;
        Ok(())
    }
}

// Fixture-only native bridge. The production crate exposes no raw pointer
// enrollment or ledger API. Only trusted CI code may call these functions.
// The Swift fixture owns the scope, serializes calls and destroys it after
// its awaited actor method returns; no pointer may escape or be retained.
#[cfg(all(target_os = "macos", feature = "ffi-smoke"))]
#[allow(unsafe_code)]
mod smoke {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[no_mangle]
    pub unsafe extern "C" fn sa_settlement_ledger_smoke_open(root: *const u8, length: usize,
        request: *const u8, request_len: usize) -> *mut RequestSettlementLedger {
        if root.is_null() || request.is_null() || length == 0 || length > 4096 || request_len != 16 {
            return std::ptr::null_mut();
        }
        std::panic::catch_unwind(|| {
            let path = unsafe { std::slice::from_raw_parts(root, length) };
            let id: Id = match unsafe { std::slice::from_raw_parts(request, request_len) }.try_into() {
                Ok(value) => value,
                Err(_) => { eprintln!("settlement smoke open: invalid request id"); return None; }
            };
            let root = Path::new(std::ffi::OsStr::from_bytes(path));
            let metadata = fs::symlink_metadata(root);
            let canonical = fs::canonicalize(root);
            let mode = metadata.as_ref().ok().map(|value| value.permissions().mode() & 0o7777);
            eprintln!("settlement smoke path check: absolute={} directory={} mode={:?} canonical_match={}",
                root.is_absolute(), metadata.as_ref().map(|value| value.is_dir()).unwrap_or(false),
                mode, canonical.as_ref().map(|value| value == root).unwrap_or(false));
            let ledger = match SettlementLedger::open(root) {
                Ok(value) => value,
                Err(error) => { eprintln!("settlement smoke open: directory rejected: {error:?}"); return None; }
            };
            let scope = match RequestSettlementLedger::open(ledger, id) {
                Ok(value) => value,
                Err(error) => { eprintln!("settlement smoke open: request rejected: {error:?}"); return None; }
            };
            Some(Box::into_raw(Box::new(scope)))
        }).ok().flatten().unwrap_or(std::ptr::null_mut())
    }

    // 0 = absent, positive = exact record bytes, -1 = error/uncertain.
    #[no_mangle]
    pub unsafe extern "C" fn sa_settlement_ledger_smoke_read(scope: *mut RequestSettlementLedger,
        output: *mut u8, capacity: usize) -> isize {
        if scope.is_null() || output.is_null() || capacity != MAX_SETTLEMENT_RECORD { return -1; }
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match unsafe { &mut *scope }.read() {
                Ok(None) => 0,
                Ok(Some(bytes)) if bytes.len() <= capacity => {
                    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
                    bytes.len() as isize
                }
                _ => -1,
            }
        })).unwrap_or(-1)
    }

    // 1 = inserted, 0 = occupied, -1 = error/uncertain; no retries.
    #[no_mangle]
    pub unsafe extern "C" fn sa_settlement_ledger_smoke_insert(scope: *mut RequestSettlementLedger,
        record: *const u8, length: usize) -> i32 {
        if scope.is_null() || record.is_null() || length == 0 || length > MAX_SETTLEMENT_RECORD { return -1; }
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let bytes = unsafe { std::slice::from_raw_parts(record, length) };
            match unsafe { &mut *scope }.insert(bytes) {
                Ok(()) => 1,
                Err(LedgerError::Occupied) => 0,
                Err(_) => -1,
            }
        })).unwrap_or(-1)
    }

    #[no_mangle]
    pub unsafe extern "C" fn sa_settlement_ledger_smoke_close(scope: *mut RequestSettlementLedger) {
        if !scope.is_null() { drop(unsafe { Box::from_raw(scope) }); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = fs::canonicalize(std::env::temp_dir()).unwrap();
            loop {
                let name = format!("security-agent-settlement-{}-{}", std::process::id(),
                    COUNTER.fetch_add(1, Ordering::Relaxed));
                let path = root.join(name);
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("fixture: {e}"),
                }
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn owner_checked_open_requires_the_installed_daemon_uid() {
        let f = Fixture::new();
        let actual_uid = fs::metadata(&f.0).unwrap().uid();
        assert!(SettlementLedger::open_for_uid(&f.0, actual_uid).is_ok());
        assert!(matches!(
            SettlementLedger::open_for_uid(&f.0, actual_uid.wrapping_add(1)),
            Err(LedgerError::InvalidDirectory)
        ));
        let alias_parent = f.0.parent().unwrap().join(format!(
            "security-agent-settlement-alias-{}", std::process::id()
        ));
        let _ = fs::remove_file(&alias_parent);
        symlink(f.0.parent().unwrap(), &alias_parent).unwrap();
        let alias = alias_parent.join(f.0.file_name().unwrap());
        assert!(matches!(
            SettlementLedger::open_for_uid(&alias, actual_uid),
            Err(LedgerError::InvalidDirectory)
        ));
        fs::remove_file(alias_parent).unwrap();
        let wrong_mode = f.0.join("child");
        fs::create_dir(&wrong_mode).unwrap();
        fs::set_permissions(&wrong_mode, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            SettlementLedger::open_for_uid(&wrong_mode, actual_uid),
            Err(LedgerError::InvalidDirectory)
        ));
    }

    #[test]
    fn exact_readback_reopen_and_write_once_request_scope() {
        let f = Fixture::new();
        let ledger = SettlementLedger::open(&f.0).unwrap();
        assert_eq!(ledger.read([1; 16]), Ok(None));
        ledger.insert([1; 16], b"canonical settlement").unwrap();
        drop(ledger);
        let ledger = SettlementLedger::open(&f.0).unwrap();
        assert_eq!(ledger.read([1; 16]), Ok(Some(b"canonical settlement".to_vec())));
        assert_eq!(ledger.insert([1; 16], b"canonical settlement"), Err(LedgerError::Occupied));
        assert_eq!(ledger.insert([1; 16], b"different"), Err(LedgerError::Occupied));
        ledger.insert([2; 16], b"another request").unwrap();
        assert_eq!(ledger.read([2; 16]), Ok(Some(b"another request".to_vec())));
    }

    #[test]
    fn partial_or_malformed_record_is_occupied_not_missing() {
        let f = Fixture::new();
        let ledger = SettlementLedger::open(&f.0).unwrap();
        for mode in 1..=4 {
            let request = [mode; 16];
            let path = ledger.path(request).unwrap();
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
            let mut frame = SettlementLedger::frame(request, b"record").unwrap();
            match mode {
                1 => frame.truncate(0),
                2 => frame.truncate(HEADER + 1),
                3 => frame[4] ^= 1,
                _ => frame.push(0),
            }
            file.write_all(&frame).unwrap();
            file.sync_all().unwrap();
            assert_eq!(ledger.read(request), Err(LedgerError::InvalidRecord));
            assert_eq!(ledger.insert(request, b"record"), Err(LedgerError::Occupied));
        }
    }

    #[test]
    fn reject_untrusted_paths_and_invalid_bounds() {
        let f = Fixture::new();
        let ledger = SettlementLedger::open(&f.0).unwrap();
        assert_eq!(ledger.insert([0; 16], b"record"), Err(LedgerError::InvalidRecord));
        assert_eq!(ledger.insert([1; 16], b""), Err(LedgerError::InvalidRecord));
        assert_eq!(ledger.insert([1; 16], &vec![0; MAX_SETTLEMENT_RECORD + 1]), Err(LedgerError::InvalidRecord));
        let target = f.0.join("target");
        fs::write(&target, b"unchanged").unwrap();
        symlink(&target, ledger.path([1; 16]).unwrap()).unwrap();
        assert_eq!(ledger.read([1; 16]), Err(LedgerError::InvalidRecord));
        assert_eq!(ledger.insert([1; 16], b"replace"), Err(LedgerError::Occupied));
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
        fs::set_permissions(&f.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(SettlementLedger::open(&f.0), Err(LedgerError::InvalidDirectory)));
    }

    #[test]
    fn create_new_allows_only_one_winner_for_same_request() {
        // Storage primitive stress only; production still needs a real
        // process fence for complete roster/credential transaction custody.
        let f = Fixture::new();
        let mut workers = Vec::new();
        for i in 1..=8u8 {
            let path = f.0.clone();
            workers.push(std::thread::spawn(move || {
                let ledger = SettlementLedger::open(&path).unwrap();
                (i, ledger.insert([8; 16], &[i]))
            }));
        }
        let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(_, result)| result.is_ok()).collect();
        assert_eq!(winners.len(), 1);
        assert!(results.iter().all(|(_, r)| matches!(r, Ok(()) | Err(LedgerError::Occupied))));
        let ledger = SettlementLedger::open(&f.0).unwrap();
        assert_eq!(ledger.read([8; 16]), Ok(Some(vec![winners[0].0])));
    }

    #[test]
    fn request_scope_consumes_attempt_and_rejects_missing_readback() {
        let f = Fixture::new();
        let mut premature = RequestSettlementLedger::open(SettlementLedger::open(&f.0).unwrap(), [1; 16]).unwrap();
        assert_eq!(premature.insert(b"record"), Err(LedgerError::WrongPhase));
        assert_eq!(premature.read(), Err(LedgerError::WrongPhase));
        let mut scope = RequestSettlementLedger::open(SettlementLedger::open(&f.0).unwrap(), [1; 16]).unwrap();
        assert_eq!(scope.read(), Ok(None));
        scope.insert(b"record").unwrap();
        assert_eq!(scope.read(), Ok(Some(b"record".to_vec())));
        let mut reopened = RequestSettlementLedger::open(SettlementLedger::open(&f.0).unwrap(), [1; 16]).unwrap();
        assert_eq!(reopened.read(), Ok(Some(b"record".to_vec())));
        assert_eq!(reopened.insert(b"record"), Err(LedgerError::Occupied));
        assert_eq!(reopened.read(), Err(LedgerError::WrongPhase));
        // Simulate out-of-contract external mutation, preserving the frame.
        let path = scope.ledger.path([1; 16]).unwrap();
        fs::write(&path, SettlementLedger::frame([1; 16], b"changed").unwrap()).unwrap();
        assert_eq!(scope.read(), Err(LedgerError::ChangedReadback));
        assert_eq!(scope.insert(b"record"), Err(LedgerError::WrongPhase));
    }

    #[test]
    fn request_scope_poisoned_on_uncertain_or_conflicting_insert() {
        let f = Fixture::new();
        let mut scope = RequestSettlementLedger::open(SettlementLedger::open(&f.0).unwrap(), [2; 16]).unwrap();
        assert_eq!(scope.read(), Ok(None));
        let ledger = SettlementLedger::open(&f.0).unwrap();
        ledger.insert([2; 16], b"other owner").unwrap();
        assert_eq!(scope.insert(b"record"), Err(LedgerError::Occupied));
        assert_eq!(scope.read(), Err(LedgerError::WrongPhase));
        assert_eq!(ledger.read([2; 16]), Ok(Some(b"other owner".to_vec())));
    }

}
