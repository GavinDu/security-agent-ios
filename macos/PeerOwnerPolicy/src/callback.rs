//! Synchronous bounded public-data callback adapter for a trusted owner.
//! No production C entry point, grant minting or socket is exposed. The
//! owner must retain process exclusion and ensure callbacks do not unwind.
use crate::{freshness::FreshnessRequest, gate::{FreshnessBackend, FreshnessBackendFailure,
    FreshnessObservation, FreshnessReadback}, Peer, PublicRoster, MAX_PEERS, nonzero};
use std::{ffi::c_void, time::Instant};

const OBS_CAP: usize = 17000;
pub type Callback = extern "C" fn(*mut c_void, *const u8, usize, u64, *mut u8, usize) -> usize;

pub struct CallbackBackend {
    context: *mut c_void,
    observe_fn: Callback,
    sign_fn: Callback,
    initial: Option<FreshnessObservation>,
}

impl CallbackBackend {
    /// Only a trusted synchronous native owner may construct this. Context
    /// and callbacks must remain live for the whole transaction, access only
    /// provided buffer lengths, never retain pointers or reenter the owner.
    /// The caller must keep the actual process fence through terminal write.
    #[allow(unsafe_code)]
    pub unsafe fn new(context: *mut c_void, observe_fn: Callback, sign_fn: Callback) -> Self {
        Self { context, observe_fn, sign_fn, initial: None }
    }

    fn call(&mut self, callback: Callback, request: &FreshnessRequest, expires: Instant,
        cap: usize) -> Result<Vec<u8>, FreshnessBackendFailure> {
        let remaining = expires.checked_duration_since(Instant::now())
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or(0);
        if remaining == 0 { return Err(FreshnessBackendFailure); }
        let frame = request.canonical_frame();
        let mut output = vec![0; cap];
        let length = callback(self.context, frame.as_ptr(), frame.len(), remaining, output.as_mut_ptr(), cap);
        if length == 0 || length > cap || Instant::now() >= expires {
            return Err(FreshnessBackendFailure);
        }
        output.truncate(length);
        Ok(output)
    }
}

impl FreshnessBackend for CallbackBackend {
    fn observe(&mut self, request: &FreshnessRequest, expires: Instant)
        -> Result<FreshnessObservation, FreshnessBackendFailure> {
        let bytes = self.call(self.observe_fn, request, expires, OBS_CAP)?;
        let value = decode_observation(request, &bytes).ok_or(FreshnessBackendFailure)?;
        if self.initial.is_none() { self.initial = Some(value.clone()); }
        Ok(value)
    }

    fn sign_and_verify(&mut self, request: &FreshnessRequest, initial: &FreshnessObservation,
        expires: Instant) -> Result<Vec<u8>, FreshnessBackendFailure> {
        if self.initial.as_ref() != Some(initial) { return Err(FreshnessBackendFailure); }
        self.call(self.sign_fn, request, expires, crate::stream::MAX_FRESHNESS_RESPONSE)
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let value = bytes.get(..N)?.try_into().ok()?;
    *bytes = bytes.get(N..)?;
    Some(value)
}

// Public projection only: SAOB v1 reserved zero, transaction, slot, signer,
// prior/current revisions, prior/current counts, then ordered (slot,key).
// The Swift callback first verifies the exact admitted SAPF context and full
// durable record; Rust independently checks roster structure and exact delta.
fn decode_observation(request: &FreshnessRequest, mut bytes: &[u8]) -> Option<FreshnessObservation> {
    if bytes.len() > OBS_CAP || take::<8>(&mut bytes)? != *b"SAOB\x01\x00\x00\x00" { return None; }
    let transaction = take::<16>(&mut bytes)?;
    let slot = take::<1>(&mut bytes)?[0];
    let signer = take::<32>(&mut bytes)?;
    let prior_revision = u64::from_be_bytes(take(&mut bytes)?);
    let current_revision = u64::from_be_bytes(take(&mut bytes)?);
    let prior_count = u16::from_be_bytes(take(&mut bytes)?) as usize;
    let current_count = u16::from_be_bytes(take(&mut bytes)?) as usize;
    if !nonzero(&transaction) || !(2..=254).contains(&slot) || !nonzero(&signer)
        || prior_count > MAX_PEERS || current_count > MAX_PEERS
        || bytes.len() != 33 * (prior_count + current_count) { return None; }
    let original = request.original();
    if signer == original.server() || signer == original.client()
        || prior_revision != original.revision()
        || current_revision != prior_revision.checked_add(1)? { return None; }
    fn peers(bytes: &mut &[u8], count: usize) -> Option<Vec<Peer>> {
        (0..count).map(|_| {
            let slot = take::<1>(bytes)?[0];
            Peer::new(take(bytes)?, slot).ok()
        }).collect()
    }
    let prior = PublicRoster::new(original.server(), original.generation(), original.epoch(),
        prior_revision, peers(&mut bytes, prior_count)?).ok()?;
    let current = PublicRoster::new(original.server(), original.generation(), original.epoch(),
        current_revision, peers(&mut bytes, current_count)?).ok()?;
    if !bytes.is_empty() { return None; }
    Some(FreshnessObservation { readback: FreshnessReadback { prior, current,
        request_id: original.request_id(), transaction, slot, pending: false }, signing_public_key: signer })
}

// A refusal is proven only by actual EOF before any byte. A timeout,
// I/O error or a partial prefix is a failed test, not a clean refusal.
// Kept separate so the socket behavior is exercised on Linux as well.
#[cfg(any(test, all(target_os = "macos", feature = "ffi-smoke")))]
fn empty_reply(stream: &mut std::os::unix::net::UnixStream, timeout: std::time::Duration) -> bool {
    if timeout.is_zero() || timeout > crate::stream::MAX_BUDGET { return false; }
    let Some(deadline) = Instant::now().checked_add(timeout) else { return false; };
    // Darwin may reject SO_RCVTIMEO on an already-disconnected Unix
    // socket. Use the same nonblocking absolute-deadline reader as the
    // normal response path. Reset/error/partial data still fail closed.
    if stream.set_nonblocking(true).is_err() { return false; }
    matches!(crate::stream::read_response_before(stream, &mut [0u8; 1], deadline), Ok(0))
}

// A fixture-only export, absent from default builds. It creates a local
// socketpair and an explicit synthetic trusted approval for CI; it is not
// an enrollment API and must never be shipped in a signed daemon.
#[cfg(all(target_os = "macos", feature = "ffi-smoke"))]
#[allow(unsafe_code)]
mod smoke {
    use super::*;
    use crate::{gate::{FreshnessServiceResult, OwnerGate}, local_auth, stream};
    use std::{io::Write, net::Shutdown, os::unix::net::UnixStream, time::Duration};

    #[no_mangle]
    pub unsafe extern "C" fn sa_owner_freshness_smoke(context: *mut c_void,
        frame: *const u8, frame_len: usize, observe: Callback, sign: Callback,
        output: *mut u8, capacity: usize) -> isize {
        if context.is_null() || frame.is_null() || output.is_null()
            || frame_len != crate::freshness::FRESHNESS_FRAME_LEN
            || capacity != stream::MAX_FRESHNESS_RESPONSE { return 0; }
        std::panic::catch_unwind(|| {
            let frame = unsafe { std::slice::from_raw_parts(frame, frame_len) };
            let request = FreshnessRequest::decode(frame).ok()?;
            let (owner, mut client) = UnixStream::pair().ok()?;
            let peer = local_auth::peer_identity(&owner).ok()?;
            let grant = local_auth::LocalFreshnessGrant::from_trusted_approval(peer, request, Duration::from_secs(5)).ok()?;
            client.write_all(frame).ok()?;
            client.shutdown(Shutdown::Write).ok()?;
            let authorized = local_auth::authorize_freshness(owner, grant, Duration::from_secs(2)).ok()?;
            let mut gate = OwnerGate::new(request.original().generation()).ok()?;
            let mut backend = unsafe { CallbackBackend::new(context, observe, sign) };
            let result = gate.serve_freshness(authorized, &mut backend);
            match result {
                FreshnessServiceResult::Quarantined | FreshnessServiceResult::Contained |
                    FreshnessServiceResult::Refused(_) => {
                    // A refusal is distinct from setup failure or ambiguous
                    // transport failure. Do not silently pass if any byte
                    // was emitted, EOF is absent or the read fails.
                    return empty_reply(&mut client, Duration::from_secs(2)).then_some(-1);
                }
                FreshnessServiceResult::ReplyFailed(_) => return None,
                FreshnessServiceResult::Delivered => {}
            }
            let response = stream::read_freshness_response(client, Duration::from_secs(2)).ok()?;
            if response.len() > capacity { return None; }
            unsafe { std::ptr::copy_nonoverlapping(response.as_ptr(), output, response.len()) };
            Some(response.len() as isize)
        }).ok().flatten().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refusal_requires_actual_empty_eof_not_partial_reply_or_timeout() {
        use std::{io::Write, os::unix::net::UnixStream, time::Duration};
        let budget = Duration::from_millis(30);
        let (owner, mut client) = UnixStream::pair().unwrap();
        drop(owner);
        assert!(empty_reply(&mut client, budget));
        let (mut owner, mut client) = UnixStream::pair().unwrap();
        owner.write_all(&[0]).unwrap();
        drop(owner);
        assert!(!empty_reply(&mut client, budget));
        let (_owner, mut client) = UnixStream::pair().unwrap();
        assert!(!empty_reply(&mut client, budget));
        assert!(!empty_reply(&mut client, Duration::ZERO));
    }

    #[test]
    fn projection_rejects_lengths_and_noncanonical_rosters() {
        let request = FreshnessRequest::decode(&crate::freshness::frame()).unwrap();
        let mut data = b"SAOB\x01\x00\x00\x00".to_vec();
        data.extend([4; 16]); data.push(3); data.extend([17; 32]);
        data.extend(7u64.to_be_bytes()); data.extend(8u64.to_be_bytes());
        data.extend(1u16.to_be_bytes()); data.extend(2u16.to_be_bytes());
        for (slot, key) in [(2, 8), (2, 8), (3, 9)] {
            data.push(slot); data.extend([key; 32]);
        }
        assert!(decode_observation(&request, &data).is_some());
        for end in 0..data.len() { assert!(decode_observation(&request, &data[..end]).is_none()); }
        let mut extra = data.clone(); extra.push(0);
        assert!(decode_observation(&request, &extra).is_none());
        let mut duplicate = data.clone(); let last = duplicate.len() - 33; duplicate[last] = 2;
        assert!(decode_observation(&request, &duplicate).is_none());
        let mut wrong_signer = data.clone(); wrong_signer[25..57].fill(42);
        assert!(decode_observation(&request, &wrong_signer).is_none());
    }
}
