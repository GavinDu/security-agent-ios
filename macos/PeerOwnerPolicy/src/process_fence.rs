//! Fixed-path OS advisory lock for the privileged peer owner.
//!
//! This is one primitive in the real daemon-wide fence, not a complete
//! transaction owner. Callers must acquire it before authoritative roster
//! capture and retain the returned guard through dispatch, terminal readback,
//! durable settlement and response. The directory must be provisioned by the
//! daemon administrator; this module never creates or repairs that directory.
//! Lock acquisition uses nonblocking retries with a monotonic deadline of at
//! most 30 seconds. Invoke it only on a bounded owner worker, never on Swift
//! MainActor or a request/UI thread.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use std::ffi::c_int;

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

const LOCK_NAME: &str = "peer-owner-v1.lock";
const DIRECTORY_MODE: u32 = 0o700;
const LOCK_MODE: u32 = 0o600;
const STICKY: u32 = 0o1000;
const GROUP_OR_OTHER_WRITE: u32 = 0o022;

#[cfg(target_os = "macos")]
const O_CLOEXEC: c_int = 0x0100_0000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: c_int = 0x0000_0100;
#[cfg(target_os = "linux")]
const O_CLOEXEC: c_int = 0x0008_0000;
#[cfg(target_os = "linux")]
const O_NOFOLLOW: c_int = 0x0002_0000;

/// Fail-closed validation or lock acquisition error.
#[derive(Debug)]
pub enum FenceError {
    Io(io::Error),
    InvalidDirectory,
    UnsafeAncestor,
    InvalidLockFile,
    InvalidTimeout,
    TimedOut,
    AlreadyHeld,
}

impl From<io::Error> for FenceError {
    fn from(value: io::Error) -> Self { Self::Io(value) }
}

/// An OS advisory exclusive lock held by this value's lifetime.
///
/// The lock file is intentionally persistent and must never be unlinked:
/// unlinking would let two processes lock different inodes at the same path.
pub struct ProcessFence {
    _file: File,
}

impl ProcessFence {
    /// Acquire the one fixed lock below an already-provisioned private
    /// directory. `expected_uid` is the daemon's effective UID (normally 0).
    ///
    /// Rejects noncanonical/symlink directories, wrong owner or mode,
    /// writable ancestors (except a root-owned sticky temporary ancestor used
    /// only by tests), symlink/non-regular/multiply-linked lock files, and
    /// unexpected lock ownership or permissions. Waits at most 30 seconds.
    pub fn acquire(directory: &Path, expected_uid: u32, timeout: Duration) -> Result<Self, FenceError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) { return Err(FenceError::InvalidTimeout); }
        let deadline = Instant::now().checked_add(timeout).ok_or(FenceError::InvalidTimeout)?;
        if !directory.is_absolute() { return Err(FenceError::InvalidDirectory); }
        let canonical = fs::canonicalize(directory).map_err(|_| FenceError::InvalidDirectory)?;
        if canonical != directory { return Err(FenceError::InvalidDirectory); }
        let dir_link = fs::symlink_metadata(&canonical).map_err(|_| FenceError::InvalidDirectory)?;
        let dir = fs::metadata(&canonical).map_err(|_| FenceError::InvalidDirectory)?;
        if !dir_link.file_type().is_dir()
            || !dir.is_dir()
            || dir.uid() != expected_uid
            || dir.mode() & 0o7777 != DIRECTORY_MODE
        {
            return Err(FenceError::InvalidDirectory);
        }
        Self::validate_ancestors(&canonical)?;

        let lock_path = canonical.join(LOCK_NAME);
        let before = match fs::symlink_metadata(&lock_path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() { return Err(FenceError::InvalidLockFile); }
                Some(metadata)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(FenceError::Io(error)),
        };
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).mode(LOCK_MODE)
            .custom_flags(O_CLOEXEC | O_NOFOLLOW);
        let file = options.open(&lock_path)?;
        // Lock the opened inode, not a pathname-level approximation. Use
        // LOCK_NB under a monotonic deadline; never block indefinitely.
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::Error(error)) => return Err(FenceError::Io(error)),
                Err(TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline { return Err(FenceError::TimedOut); }
                    thread::sleep(Duration::from_millis(5).min(deadline.duration_since(now)));
                }
            }
        }
        let opened = file.metadata()?;
        let after = fs::symlink_metadata(&lock_path)?;
        if !opened.file_type().is_file()
            || !after.file_type().is_file()
            || opened.dev() != after.dev()
            || opened.ino() != after.ino()
            || before.as_ref().is_some_and(|value| value.dev() != opened.dev() || value.ino() != opened.ino())
            || opened.uid() != expected_uid
            || opened.nlink() != 1
            || opened.mode() & 0o7777 != LOCK_MODE
            || opened.len() != 0
        {
            return Err(FenceError::InvalidLockFile);
        }
        Ok(Self { _file: file })
    }

    fn validate_ancestors(directory: &Path) -> Result<(), FenceError> {
        let mut current: PathBuf = directory.to_path_buf();
        while let Some(parent) = current.parent() {
            if parent == current { break; }
            let link = fs::symlink_metadata(parent).map_err(|_| FenceError::UnsafeAncestor)?;
            let metadata = fs::metadata(parent).map_err(|_| FenceError::UnsafeAncestor)?;
            if !link.file_type().is_dir() || !metadata.is_dir() {
                return Err(FenceError::UnsafeAncestor);
            }
            let mode = metadata.mode() & 0o7777;
            // A sticky, root-owned shared temp ancestor cannot be used to
            // replace entries owned by another UID. All other ancestors must
            // be non-writable by group/other.
            let safe_sticky = metadata.uid() == 0 && mode & STICKY != 0;
            if (metadata.uid() != 0 && metadata.uid() != fs::metadata(directory).map_err(|_| FenceError::InvalidDirectory)?.uid())
                || (mode & GROUP_OR_OTHER_WRITE != 0 && !safe_sticky) {
                return Err(FenceError::UnsafeAncestor);
            }
            // The dedicated directory itself was checked for exact owner/mode.
            if parent == Path::new("/") { break; }
            current = parent.to_path_buf();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = root.join(format!("sa-peer-fence-{}-{}", std::process::id(), NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
            Self(path)
        }
        fn uid(path: &Path) -> u32 {
            fs::metadata(path).unwrap().uid()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    /// Executed only by the parent test's child process. The readiness file
    /// is written only after the OS lock has been acquired.
    #[test]
    fn child_holds_fence_until_exit() {
        let Ok(directory) = std::env::var("SA_PEER_FENCE_CHILD_DIRECTORY") else { return; };
        let expected_uid: u32 = std::env::var("SA_PEER_FENCE_CHILD_UID")
            .expect("child uid").parse().expect("valid child uid");
        let ready_file = std::env::var("SA_PEER_FENCE_CHILD_READY_FILE")
            .expect("child readiness file");
        let _guard = ProcessFence::acquire(Path::new(&directory), expected_uid,
            Duration::from_secs(2)).expect("child acquires process fence");
        fs::write(ready_file, b"held").expect("publish child lock readiness");
        thread::sleep(Duration::from_millis(400));
    }

    #[test]
    fn independent_process_holds_lock_until_exit_without_replacing_inode() {
        use std::process::{Command, Stdio};

        let fixture = Fixture::new();
        let lock_path = fixture.0.join(LOCK_NAME);
        let ready_file = fixture.0.join("child-ready");
        let expected_uid = Fixture::uid(&fixture.0);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "process_fence::tests::child_holds_fence_until_exit"])
            .env("SA_PEER_FENCE_CHILD_DIRECTORY", &fixture.0)
            .env("SA_PEER_FENCE_CHILD_UID", expected_uid.to_string())
            .env("SA_PEER_FENCE_CHILD_READY_FILE", &ready_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn independent lock owner");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ready_file.is_file() { break; }
            if let Some(status) = child.try_wait().expect("poll child lock owner") {
                panic!("child exited before acquiring process fence: {status}");
            }
            assert!(Instant::now() < deadline, "timed out waiting for child lock acquisition");
            thread::sleep(Duration::from_millis(5));
        }
        let held_inode = fs::metadata(&lock_path).expect("persistent lock file").ino();
        assert!(matches!(
            ProcessFence::acquire(&fixture.0, expected_uid, Duration::from_millis(60)),
            Err(FenceError::TimedOut)
        ), "a second OS process must not enter while the child holds the lock");
        let status = child.wait().expect("wait for child lock owner");
        assert!(status.success(), "child lock owner failed: {status}");
        let _parent_guard = ProcessFence::acquire(&fixture.0, expected_uid,
            Duration::from_secs(2)).expect("lock released when child exits");
        assert_eq!(fs::metadata(&lock_path).unwrap().ino(), held_inode,
            "lock inode must remain stable across owner exit/reacquisition");
    }

    #[test]
    fn fixed_lock_serializes_independent_file_handles_until_guard_drop() {
        let fixture = Fixture::new();
        let first = ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(2)).unwrap();
        let path = fixture.0.clone();
        let expected_uid = Fixture::uid(&fixture.0);
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let guard = ProcessFence::acquire(&path, expected_uid, Duration::from_secs(2)).unwrap();
            tx.send(()).unwrap();
            drop(guard);
        });
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        drop(first);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn refuses_wrong_owner_mode_and_symlink_lock() {
        let fixture = Fixture::new();
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0).wrapping_add(1), Duration::from_secs(2)),
            Err(FenceError::InvalidDirectory)));
        let lock = fixture.0.join(LOCK_NAME);
        #[cfg(unix)]
        std::os::unix::fs::symlink(fixture.0.join("missing-target"), &lock).unwrap();
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(2)),
            Err(FenceError::InvalidLockFile)));
    }

    #[test]
    fn refuses_zero_or_unbounded_wait_and_times_out_on_held_lock() {
        let fixture = Fixture::new();
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::ZERO),
            Err(FenceError::InvalidTimeout)));
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(31)),
            Err(FenceError::InvalidTimeout)));
        let first = ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(2)).unwrap();
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_millis(40)),
            Err(FenceError::TimedOut)));
        drop(first);
        assert!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn refuses_noncanonical_directory_and_non_private_directory_mode() {
        let fixture = Fixture::new();
        let alias = fixture.0.with_extension("alias");
        std::os::unix::fs::symlink(&fixture.0, &alias).unwrap();
        assert!(matches!(ProcessFence::acquire(&alias, Fixture::uid(&fixture.0), Duration::from_secs(2)),
            Err(FenceError::InvalidDirectory)));
        fs::remove_file(&alias).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(ProcessFence::acquire(&fixture.0, Fixture::uid(&fixture.0), Duration::from_secs(2)),
            Err(FenceError::InvalidDirectory)));
    }
}
