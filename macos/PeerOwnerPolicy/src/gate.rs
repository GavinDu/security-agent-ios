//! Single-owner in-process transaction gate for the future Rust daemon.
//! All methods must be called by a trusted adapter after real OS authorization
//! and while excluding alternate writers. Structs are not network capabilities.
//! Durable proof inputs are readbacks supplied by the trusted journal adapter;
//! they are not proof of disk writes or daemon fencing by themselves.
//! This module deliberately does not open BoringTun, sockets or a journal.

use super::{nonzero, Id, PeerDelta, PublicRoster, UntrustedRequest};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    Busy, Quarantined, WrongLease, WrongPhase, InvalidPlan, InvalidEvidence, Expired, Exhausted,
}

/// Failure at one of the trusted boundaries of a fenced mutation entry.
#[cfg(unix)]
#[derive(Debug)]
pub enum FencedMutationError<C, O> {
    Fence(crate::process_fence::FenceError),
    Capture(C),
    Gate(GateError),
    Operation(O),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution { Committed, RolledBack }

/// Local, non-serializable handle; only the one trusted owner instance can
/// issue it. The adapter must generate a fresh generation on every restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    generation: Id,
    serial: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    request: UntrustedRequest,
    before: PublicRoster,
    after: PublicRoster,
    delta: PeerDelta,
}

impl Plan {
    pub fn request(&self) -> &UntrustedRequest { &self.request }
    pub fn before(&self) -> &PublicRoster { &self.before }
    pub fn after(&self) -> &PublicRoster { &self.after }
    pub fn delta(&self) -> PeerDelta { self.delta }
}

/// Only trusted durable journal readback may supply this value. The gate
/// verifies exact plan equality, not whether the adapter actually synced disk.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedReadback {
    pub transaction: Id,
    pub plan: Plan,
}

/// Trusted adapter must have fenced ALL writes for this exact transaction
/// before capturing the terminal roster. This type is not a fence primitive.
pub struct TerminalReadback {
    pub transaction: Id,
    pub inventory: PublicRoster,
}

/// Exact durable journal readback after atomic settlement.
pub struct SettledReadback {
    pub transaction: Id,
    pub request_id: Id,
    pub resolution: Resolution,
    pub current: PublicRoster,
}

enum Phase {
    Acquired,
    Preparing(Id),
    Prepared(Id),
    Dispatched(Id),
    Terminal(Id, Resolution, PublicRoster),
    Settled,
}

struct Active {
    lease: Lease,
    plan: Plan,
    phase: Phase,
}

enum State {
    Idle,
    Active(Box<Active>),
    Freshness(Box<FreshnessActive>),
    Quarantined,
}

/// Trusted adapter must supply the complete latest committed enrollment
/// readback and both authoritative public rosters under the exclusive fence.
/// These are structural checks, not proof of durable storage or provenance.
#[derive(Clone, PartialEq, Eq)]
pub struct FreshnessReadback {
    pub prior: PublicRoster,
    pub current: PublicRoster,
    pub request_id: Id,
    pub transaction: Id,
    pub slot: u8,
    pub pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FreshnessLease {
    generation: Id,
    serial: u64,
}

/// Connection-bound reply handle; cannot expose the raw socket or be cloned.
/// Dropping it without finishing leaves the gate occupied: the trusted
/// adapter must quarantine on an ambiguous final observation.
#[cfg(unix)]
struct FreshnessReply {
    lease: FreshnessLease,
    stream: std::os::unix::net::UnixStream,
    expires: std::time::Instant,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessReplyError {
    Gate(GateError),
    Transport(crate::stream::WriteError),
}

/// A contained abort never emitted a response. Uncertain or changed
/// evidence quarantines the actual gate rather than silently releasing it.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessAbortDisposition { Contained, Quarantined }

/// Owns the original authorized reply and the exclusive gate borrow until
/// one terminal action returns. Dropping (including unwinding) quarantines
/// before another operation may start. No raw socket or lease is exposed.
/// This is in-process containment, NOT a cross-process fence or a proof
/// of signer/journal provenance. The trusted adapter owes both.
#[cfg(unix)]
#[must_use = "finish or abort the freshness transaction; dropping quarantines"]
pub struct FreshnessTransaction<'a> {
    gate: &'a mut OwnerGate,
    request: crate::freshness::FreshnessRequest,
    reply: Option<FreshnessReply>,
    terminal: bool,
}

#[cfg(unix)]
impl FreshnessTransaction<'_> {
    pub fn request(&self) -> &crate::freshness::FreshnessRequest { &self.request }

    /// Consumes the only reply. A write error is ambiguous; quarantine
    /// instead of permitting a second attempt or another lease.
    pub fn finish(mut self, evidence: FreshnessReadback, signed_public_response: &[u8])
        -> Result<(), FreshnessReplyError>
    {
        let Some(reply) = self.reply.take() else {
            return Err(FreshnessReplyError::Gate(GateError::WrongLease));
        };
        let result = self.gate.finish_freshness_and_reply(reply, evidence, signed_public_response);
        if !matches!(result, Ok(()) | Err(FreshnessReplyError::Gate(GateError::Expired))) {
            self.gate.state = State::Quarantined;
        }
        self.terminal = true;
        result
    }

    pub fn abort(mut self, evidence: Option<FreshnessReadback>)
        -> Result<FreshnessAbortDisposition, GateError>
    {
        let Some(reply) = self.reply.take() else { return Err(GateError::WrongLease); };
        let result = self.gate.abort_freshness_and_close(reply, evidence);
        if result.is_err() { self.gate.state = State::Quarantined; }
        self.terminal = true;
        result
    }
}

#[cfg(unix)]
impl Drop for FreshnessTransaction<'_> {
    fn drop(&mut self) {
        if !self.terminal {
            // Close the connection without writing before releasing the
            // exclusive borrow, even if unwinding happened during finish.
            if let Some(reply) = self.reply.take() {
                let lease = reply.lease;
                drop(reply);
                if self.gate.quarantine_freshness(lease).is_ok() { return; }
            }
            self.gate.state = State::Quarantined;
        }
    }
}

/// One authoritative observation, including the independently pinned
/// signing identity. The trusted backend must capture journal and complete
/// inventory under its real exclusive fence, not from client fields.
#[cfg(unix)]
#[derive(Clone, PartialEq, Eq)]
pub struct FreshnessObservation {
    pub readback: FreshnessReadback,
    pub signing_public_key: [u8; 32],
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshnessBackendFailure;

/// Synchronous trusted-owner adapter. The same caller must hold the actual
/// cross-process fence for the entire service call, including socket write.
/// The implementation must enforce its own bounded I/O and honor deadlines;
/// Rust cannot preempt a blocking callback. Final observation must either
/// prove containment or fail, even when the approval has expired.
/// Never implement this with data supplied by an untrusted request handler.
#[cfg(unix)]
pub trait FreshnessBackend {
    fn observe(&mut self, request: &crate::freshness::FreshnessRequest,
        expires: std::time::Instant) -> Result<FreshnessObservation, FreshnessBackendFailure>;

    /// Only canonical public response bytes, signed and verified against the
    /// exact observation and request, including the nonce and pinned signer.
    /// This crate does not implement the cryptographic signer or verifier.
    fn sign_and_verify(&mut self, request: &crate::freshness::FreshnessRequest,
        initial: &FreshnessObservation, expires: std::time::Instant)
        -> Result<Vec<u8>, FreshnessBackendFailure>;
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessServiceResult {
    Delivered,
    Refused(GateError),
    Contained,
    Quarantined,
    ReplyFailed(FreshnessReplyError),
}

/// Trusted adapter contract for a bounded duplex transaction. The grant
/// must cryptographically bind request, independently minted unpredictable
/// lease ID, initial signer and roster, and authorized lifetime. Terminal
/// verification must authenticate the remote client and bind its exact
/// terminal observation to the issued grant (not just an echoed lease ID).
/// This crate does not implement the cryptography or actual process fence.
#[cfg(unix)]
pub trait ContinuationBackend {
    fn observe(&mut self, request: &crate::freshness::ContinuationRequest, expires: std::time::Instant)
        -> Result<FreshnessObservation, FreshnessBackendFailure>;
    fn issue_grant(&mut self, request: &crate::freshness::ContinuationRequest, lease_id: Id,
        initial: &FreshnessObservation, expires: std::time::Instant)
        -> Result<Vec<u8>, FreshnessBackendFailure>;
    fn verify_terminal(&mut self, request: &crate::freshness::ContinuationRequest, lease_id: Id,
        initial: &FreshnessObservation, grant: &[u8], acknowledgment: &[u8], expires: std::time::Instant)
        -> Result<(), FreshnessBackendFailure>;

    /// Settlement-capable path only. Backend MUST atomically persist and
    /// reread the authenticated exact record before signing; it must not
    /// reissue on an existing or uncertain insert. Default refuses, never
    /// silently falls back to EOF-only completion.
    fn settle_terminal(&mut self, _request: &crate::freshness::ContinuationRequest, _lease_id: Id,
        _initial: &FreshnessObservation, _grant: &[u8], _acknowledgment: &[u8], _expires: std::time::Instant)
        -> Result<Vec<u8>, FreshnessBackendFailure>
    { Err(FreshnessBackendFailure) }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinuationResult {
    VerifiedTerminal,
    DeliveredSettlement,
    Refused(GateError),
    Quarantined,
}

/// On any uncertain exit after acquiring the gate, close the owned
/// connection and quarantine, including panic during a backend callback.
#[cfg(unix)]
struct ContinuationCustody<'a> {
    gate: &'a mut OwnerGate,
    stream: Option<std::os::unix::net::UnixStream>,
    lease: FreshnessLease,
    settled: bool,
}

#[cfg(unix)]
impl Drop for ContinuationCustody<'_> {
    fn drop(&mut self) {
        drop(self.stream.take());
        if !self.settled { self.gate.state = State::Quarantined; }
    }
}

struct FreshnessActive {
    lease: FreshnessLease,
    evidence: FreshnessReadback,
    expires: std::time::Instant,
}

/// One instance per verified daemon generation. An exclusive mutable borrow
/// serializes operations inside the process; no Clone or reset API. Drop or
/// restart is NOT a fence: the future startup adapter must recover pending
/// durable work and prove containment before constructing a fresh gate.
pub struct OwnerGate {
    generation: Id,
    serial: u64,
    state: State,
    last_settled: Option<PublicRoster>,
    // Retained from authoritative capture until exact settlement and release.
    // Quarantine keeps the lock until process exit/startup reconciliation.
    #[cfg(unix)]
    process_fence: Option<crate::process_fence::ProcessFence>,
}

impl OwnerGate {
    /// Only construct after startup reconciliation and verified exclusion of
    /// alternate writers. No authentication is performed by this constructor.
    pub fn new(generation: Id) -> Result<Self, GateError> {
        if !nonzero(&generation) { return Err(GateError::InvalidPlan); }
        Ok(Self { generation, serial: 0, state: State::Idle, last_settled: None,
            #[cfg(unix)]
            process_fence: None })
    }

    /// Run an owner operation while retaining the fixed-path OS process
    /// fence. Capture the authoritative roster INSIDE the operation closure,
    /// after this method acquires the lock. Keep prepare, dispatch, terminal
    /// inventory, durable settlement and response work inside the closure.
    ///
    /// If the closure returns with a mutation still active, the gate retains
    /// the lock until exact settlement and release. Quarantine and panic also
    /// retain it until this gate is dropped (normally daemon exit), forcing
    /// the next daemon generation through startup reconciliation. A nested
    /// acquisition is refused.
    ///
    /// This does not provision the private directory, authenticate callers,
    /// or prove observation provenance. The trusted daemon adapter still
    /// owes those contracts. Run on a bounded owner worker, never MainActor.
    #[cfg(unix)]
    fn with_process_fence<T>(
        &mut self,
        directory: &std::path::Path,
        expected_uid: u32,
        timeout: std::time::Duration,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, crate::process_fence::FenceError> {
        if self.process_fence.is_some() {
            return Err(crate::process_fence::FenceError::AlreadyHeld);
        }
        let fence = crate::process_fence::ProcessFence::acquire(directory, expected_uid, timeout)?;
        self.process_fence = Some(fence);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| operation(self)));
        match result {
            Ok(value) => {
                // A completed read-only operation returns to Idle. A mutation
                // that is still active retains the guard until release().
                if matches!(self.state, State::Idle) {
                    drop(self.process_fence.take());
                }
                Ok(value)
            }
            Err(payload) => {
                self.state = State::Quarantined;
                // Do not release the lock on uncertain unwind.
                std::panic::resume_unwind(payload)
            }
        }
    }

    /// Invoke only for an OS-authenticated caller authorized for exact request.
    /// The trusted adapter supplies a complete fresh verified roster.
    fn acquire(&mut self, request: UntrustedRequest, before: PublicRoster)
        -> Result<(Lease, Plan), GateError>
    {
        match self.state {
            State::Idle => {},
            State::Quarantined => return Err(GateError::Quarantined),
            State::Active(_) | State::Freshness(_) => return Err(GateError::Busy),
        }
        if request.generation() != self.generation ||
            self.last_settled.as_ref().is_some_and(|last| last != &before) {
            return Err(GateError::InvalidPlan);
        }
        let delta = before.propose(&request).map_err(|_| GateError::InvalidPlan)?;
        let mut after = before.clone();
        match delta {
            PeerDelta::Enroll(peer) => {
                after.peers.push(peer);
                after.peers.sort_by_key(|peer| peer.slot());
            }
            PeerDelta::Revoke(peer) => after.peers.retain(|p| *p != peer),
        }
        // Both daemon observations are at the pre-settlement journal revision.
        // Only durable settlement advances the journal revision.
        let plan = Plan { request, before, after, delta };
        self.serial = self.serial.checked_add(1).ok_or(GateError::Exhausted)?;
        let lease = Lease { generation: self.generation, serial: self.serial };
        self.state = State::Active(Box::new(Active { lease, plan: plan.clone(), phase: Phase::Acquired }));
        Ok((lease, plan))
    }

    /// Sole public peer-mutation entry: acquire the process lock first,
    /// capture the complete authoritative roster second, then keep the lock
    /// for the entire caller-supplied transaction. If the operation returns
    /// before exact settlement/release, the OwnerGate retains the lock.
    #[cfg(unix)]
    pub fn with_fenced_mutation<T, C, O>(
        &mut self,
        directory: &std::path::Path,
        expected_uid: u32,
        timeout: std::time::Duration,
        authorized: crate::local_auth::AuthorizedRequest,
        capture: impl FnOnce() -> Result<PublicRoster, C>,
        operation: impl FnOnce(&mut Self, Lease, Plan, &mut std::os::unix::net::UnixStream) -> Result<T, O>,
    ) -> Result<T, FencedMutationError<C, O>> {
        match self.with_process_fence(directory, expected_uid, timeout, |gate| {
            let before = capture().map_err(FencedMutationError::Capture)?;
            let (lease, plan, mut stream) = gate.acquire_authorized(authorized, before)
                .map_err(FencedMutationError::Gate)?;
            match operation(gate, lease, plan, &mut stream) {
                Ok(value) => {
                    // The response callback has completed while the OS fence
                    // is still held. Only now may a settled/acquired lease
                    // release; any unfinished phase quarantines in release().
                    gate.release(lease).map_err(FencedMutationError::Gate)?;
                    Ok(value)
                }
                Err(error) => {
                    // Any callback error is ambiguous unless it explicitly
                    // completed successfully. Never permit a retry in-place.
                    let _ = gate.quarantine(lease);
                    Err(FencedMutationError::Operation(error))
                }
            }
        }) {
            Ok(result) => result,
            Err(error) => Err(FencedMutationError::Fence(error)),
        }
    }

    /// Public read-only freshness service with OS exclusion held through the
    /// final observation and response on the original authenticated stream.
    #[cfg(unix)]
    pub fn serve_freshness_fenced(
        &mut self,
        directory: &std::path::Path,
        expected_uid: u32,
        timeout: std::time::Duration,
        authorized: crate::local_auth::AuthorizedFreshness,
        backend: &mut impl FreshnessBackend,
    ) -> Result<FreshnessServiceResult, crate::process_fence::FenceError> {
        self.with_process_fence(directory, expected_uid, timeout,
            |gate| gate.serve_freshness(authorized, backend))
    }

    /// Public duplex service with OS exclusion held through grant, terminal
    /// verification and final observation.
    #[cfg(unix)]
    pub fn serve_continuation_fenced(
        &mut self,
        directory: &std::path::Path,
        expected_uid: u32,
        timeout: std::time::Duration,
        authorized: crate::local_auth::AuthorizedContinuation,
        backend: &mut impl ContinuationBackend,
    ) -> Result<ContinuationResult, crate::process_fence::FenceError> {
        self.with_process_fence(directory, expected_uid, timeout,
            |gate| gate.serve_continuation(authorized, backend))
    }

    /// Settlement-required variant; no EOF-only downgrade is possible.
    #[cfg(unix)]
    pub fn serve_settled_continuation_fenced(
        &mut self,
        directory: &std::path::Path,
        expected_uid: u32,
        timeout: std::time::Duration,
        authorized: crate::local_auth::AuthorizedContinuation,
        backend: &mut impl ContinuationBackend,
    ) -> Result<ContinuationResult, crate::process_fence::FenceError> {
        self.with_process_fence(directory, expected_uid, timeout,
            |gate| gate.serve_settled_continuation(authorized, backend))
    }

    /// Trusted internal acquisition after the process fence and roster capture.
    #[cfg(unix)]
    pub(crate) fn acquire_authorized(&mut self, authorized: crate::local_auth::AuthorizedRequest,
        before: PublicRoster)
        -> Result<(Lease, Plan, std::os::unix::net::UnixStream), GateError>
    {
        let (request, stream) = authorized.into_parts().ok_or(GateError::InvalidPlan)?;
        let (lease, plan) = self.acquire(request, before)?;
        Ok((lease, plan, stream))
    }

    /// Read-only acquisition shares the mutation gate, but returns no
    /// mutation plan or dispatch handle. The adapter must hold the actual
    /// process fence and supply genuine latest-receipt journal readbacks.
    #[cfg(unix)]
    fn acquire_freshness(&mut self, authorized: crate::local_auth::AuthorizedFreshness,
        evidence: FreshnessReadback)
        -> Result<(FreshnessLease, crate::freshness::FreshnessRequest, FreshnessReply), GateError>
    {
        let (request, stream, expires) = authorized.into_parts().ok_or(GateError::InvalidPlan)?;
        let lease = self.acquire_freshness_inner(request, evidence, expires)?;
        Ok((lease, request, FreshnessReply { lease, stream, expires }))
    }

    /// The sole public freshness acquisition path owns the gate until
    /// terminal settlement. It cannot return a detached reply or lease.
    #[cfg(unix)]
    pub fn begin_freshness_transaction(&mut self, authorized: crate::local_auth::AuthorizedFreshness,
        evidence: FreshnessReadback) -> Result<FreshnessTransaction<'_>, GateError>
    {
        let (_, request, reply) = self.acquire_freshness(authorized, evidence)?;
        Ok(FreshnessTransaction { gate: self, request, reply: Some(reply), terminal: false })
    }

    /// Execute one authorized read-only operation on the owner worker.
    /// No reply bytes escape to the adapter after settlement. No callback
    /// can get a detached socket or lease. This is not a live listener,
    /// a grant issuer, a process fence, or an implementation of signing.
    #[cfg(unix)]
    pub(crate) fn serve_freshness(&mut self, authorized: crate::local_auth::AuthorizedFreshness,
        backend: &mut impl FreshnessBackend) -> FreshnessServiceResult
    {
        match self.state {
            State::Idle => {},
            State::Quarantined => return FreshnessServiceResult::Refused(GateError::Quarantined),
            _ => return FreshnessServiceResult::Refused(GateError::Busy),
        }
        let Some((request, expires)) = authorized.context() else {
            return FreshnessServiceResult::Refused(GateError::Expired);
        };
        // An unavailable authoritative observation is an uncertain owner
        // state, not permission to accept another operation.
        // Reserve a conservative state before calling untrusted-to-the-gate
        // external I/O so an unwind during initial observation cannot leave
        // the owner apparently healthy. Only a successful observation
        // restores Idle for this single acquisition.
        self.state = State::Quarantined;
        let initial = match backend.observe(&request, expires) {
            Ok(value) if nonzero(&value.signing_public_key) => value,
            _ => return FreshnessServiceResult::Quarantined,
        };
        self.state = State::Idle;
        let transaction = match self.begin_freshness_transaction(authorized, initial.readback.clone()) {
            Ok(value) => value,
            Err(error) => return FreshnessServiceResult::Refused(error),
        };
        let response = if std::time::Instant::now() < expires {
            backend.sign_and_verify(transaction.request(), &initial, expires).ok()
        } else { None };
        // Even on signing failure, require a genuine final observation.
        // Signer drift is just as ambiguous as journal/inventory drift.
        let final_observation = backend.observe(transaction.request(), expires).ok();
        if final_observation.as_ref() != Some(&initial) {
            let _ = transaction.abort(None);
            return FreshnessServiceResult::Quarantined;
        }
        let Some(response) = response.filter(|bytes| !bytes.is_empty()
            && bytes.len() <= crate::stream::MAX_FRESHNESS_RESPONSE) else {
            return match transaction.abort(Some(initial.readback)) {
                Ok(FreshnessAbortDisposition::Contained) => FreshnessServiceResult::Contained,
                _ => FreshnessServiceResult::Quarantined,
            };
        };
        match transaction.finish(initial.readback, &response) {
            Ok(()) => FreshnessServiceResult::Delivered,
            Err(FreshnessReplyError::Gate(GateError::Expired)) => FreshnessServiceResult::Contained,
            Err(error) => FreshnessServiceResult::ReplyFailed(error),
        }
    }

    /// Separate duplex service. No SAPF response or detached lease can
    /// enter this path. The exclusive gate borrow and original connection
    /// survive grant delivery, terminal verification and final observation.
    /// Caller holds the actual cross-process fence throughout. EOF alone
    /// is not an authenticated success response to the client.
    #[cfg(unix)]
    pub(crate) fn serve_continuation(&mut self, authorized: crate::local_auth::AuthorizedContinuation,
        backend: &mut impl ContinuationBackend) -> ContinuationResult
    {
        self.serve_continuation_inner(authorized, backend, false)
    }

    /// Explicit settlement-required policy, selected by trusted owner
    /// before serving the stream; no network-controlled downgrade.
    #[cfg(unix)]
    pub(crate) fn serve_settled_continuation(&mut self, authorized: crate::local_auth::AuthorizedContinuation,
        backend: &mut impl ContinuationBackend) -> ContinuationResult
    {
        self.serve_continuation_inner(authorized, backend, true)
    }

    #[cfg(unix)]
    fn serve_continuation_inner(&mut self, authorized: crate::local_auth::AuthorizedContinuation,
        backend: &mut impl ContinuationBackend, require_settlement: bool) -> ContinuationResult
    {
        match self.state {
            State::Idle => {},
            State::Quarantined => return ContinuationResult::Refused(GateError::Quarantined),
            _ => return ContinuationResult::Refused(GateError::Busy),
        }
        let Some((request, lease_id, stream, expires)) = authorized.into_parts() else {
            return ContinuationResult::Refused(GateError::Expired);
        };
        if !nonzero(&lease_id) || request.freshness().original().generation() != self.generation {
            return ContinuationResult::Refused(GateError::InvalidPlan);
        }
        // Initial external observation may fail or unwind. Preserve a
        // conservative gate until exact acquisition is possible.
        self.state = State::Quarantined;
        let initial = match backend.observe(&request, expires) {
            Ok(value) if nonzero(&value.signing_public_key) => value,
            _ => return ContinuationResult::Quarantined,
        };
        self.state = State::Idle;
        let lease = match self.acquire_freshness_inner(*request.freshness(), initial.readback.clone(), expires) {
            Ok(value) => value,
            Err(_) => { self.state = State::Quarantined; return ContinuationResult::Quarantined; }
        };
        let mut custody = ContinuationCustody { gate: self, stream: Some(stream), lease, settled: false };
        let live = || std::time::Instant::now() < expires;
        if !live() { return ContinuationResult::Quarantined; }
        let grant = match backend.issue_grant(&request, lease_id, &initial, expires) {
            Ok(value) if !value.is_empty() && value.len() <= crate::stream::MAX_FRESHNESS_RESPONSE => value,
            _ => return ContinuationResult::Quarantined,
        };
        if !live() || backend.observe(&request, expires).ok().as_ref() != Some(&initial) || !live() {
            return ContinuationResult::Quarantined;
        }
        let Some(stream) = custody.stream.as_mut() else { return ContinuationResult::Quarantined; };
        if crate::stream::write_continuation_grant(stream, &grant, expires).is_err() {
            return ContinuationResult::Quarantined;
        }
        let ack = match crate::stream::read_continuation_ack(stream, expires) {
            Ok(value) => value,
            Err(_) => return ContinuationResult::Quarantined,
        };
        if !live() { return ContinuationResult::Quarantined; }
        if require_settlement {
            // The settlement callback performs terminal verification itself,
            // exactly once, then durable insert/readback and signing.
            let receipt = match backend.settle_terminal(&request, lease_id, &initial, &grant, &ack, expires) {
                Ok(bytes) if !bytes.is_empty() && bytes.len() <= crate::stream::MAX_FRESHNESS_RESPONSE => bytes,
                _ => return ContinuationResult::Quarantined,
            };
            if !live() || backend.observe(&request, expires).ok().as_ref() != Some(&initial) || !live() {
                return ContinuationResult::Quarantined;
            }
            if crate::stream::write_continuation_settlement(stream, &receipt, expires).is_err()
                || !live() || backend.observe(&request, expires).ok().as_ref() != Some(&initial) || !live()
            {
                return ContinuationResult::Quarantined;
            }
        } else if backend.verify_terminal(&request, lease_id, &initial, &grant, &ack, expires).is_err()
            || !live() || backend.observe(&request, expires).ok().as_ref() != Some(&initial) || !live()
        {
            return ContinuationResult::Quarantined;
        }
        // No further client operation may use this connection or lease.
        // Close first; no release on an uncertain write or observation.
        drop(custody.stream.take());
        if custody.gate.finish_freshness(custody.lease, initial.readback).is_err() {
            return ContinuationResult::Quarantined;
        }
        custody.settled = true;
        if require_settlement { ContinuationResult::DeliveredSettlement }
        else { ContinuationResult::VerifiedTerminal }
    }

    fn acquire_freshness_inner(&mut self, request: crate::freshness::FreshnessRequest,
        evidence: FreshnessReadback, expires: std::time::Instant)
        -> Result<FreshnessLease, GateError>
    {
        match self.state {
            State::Idle => {},
            State::Quarantined => return Err(GateError::Quarantined),
            State::Active(_) | State::Freshness(_) => return Err(GateError::Busy),
        }
        let original = request.original();
        if std::time::Instant::now() >= expires || evidence.pending ||
            original.generation() != self.generation ||
            evidence.request_id != original.request_id() || !nonzero(&evidence.transaction) ||
            self.last_settled.as_ref().is_some_and(|last| last != &evidence.current) {
            return Err(GateError::InvalidEvidence);
        }
        let PeerDelta::Enroll(peer) = evidence.prior.propose(original)
            .map_err(|_| GateError::InvalidEvidence)? else { return Err(GateError::InvalidEvidence); };
        let mut expected = evidence.prior.clone();
        expected.peers.push(peer);
        expected.peers.sort_by_key(|p| p.slot());
        expected.revision = expected.revision.checked_add(1).ok_or(GateError::InvalidEvidence)?;
        if peer.slot() != evidence.slot || expected != evidence.current {
            return Err(GateError::InvalidEvidence);
        }
        self.serial = self.serial.checked_add(1).ok_or(GateError::Exhausted)?;
        let lease = FreshnessLease { generation: self.generation, serial: self.serial };
        self.state = State::Freshness(Box::new(FreshnessActive { lease, evidence, expires }));
        Ok(lease)
    }

    /// Final exact readback before release; drift quarantines. Expiry with
    /// unchanged evidence releases containment but must discard the reply.
    /// This method alone does not deliver a response or prove a signature.
    fn finish_freshness(&mut self, lease: FreshnessLease, evidence: FreshnessReadback)
        -> Result<(), GateError>
    {
        let active = match &self.state {
            State::Freshness(active) if active.lease == lease => active,
            State::Quarantined => return Err(GateError::Quarantined),
            _ => return Err(GateError::WrongLease),
        };
        if active.evidence != evidence {
            self.state = State::Quarantined;
            return Err(GateError::InvalidEvidence);
        }
        let expired = std::time::Instant::now() >= active.expires;
        self.last_settled = Some(evidence.current);
        self.state = State::Idle;
        if expired { Err(GateError::Expired) } else { Ok(()) }
    }

    /// Finish the exact lease before emitting a single bounded response on
    /// its original authorized connection. The mutable gate stays borrowed
    /// through the write. Trusted adapter must retain real cross-process
    /// exclusion and pass only the verified public signed response bytes.
    /// Partial I/O is not success; receiver must require exact length + EOF.
    #[cfg(unix)]
    fn finish_freshness_and_reply(&mut self, reply: FreshnessReply,
        evidence: FreshnessReadback, signed_public_response: &[u8])
        -> Result<(), FreshnessReplyError>
    {
        self.finish_freshness(reply.lease, evidence).map_err(FreshnessReplyError::Gate)?;
        crate::stream::write_freshness_response(reply.stream, signed_public_response, reply.expires)
            .map_err(FreshnessReplyError::Transport)
    }

    /// Consume the original reply without sending any bytes. Only an exact
    /// trusted final readback permits release, even after approval expiry.
    /// A missing or changed readback quarantines both operation types.
    /// The adapter must retain the real process fence until this returns.
    #[cfg(unix)]
    fn abort_freshness_and_close(&mut self, reply: FreshnessReply,
        evidence: Option<FreshnessReadback>)
        -> Result<FreshnessAbortDisposition, GateError>
    {
        let lease = reply.lease;
        let active = match &self.state {
            State::Freshness(active) if active.lease == lease => active,
            State::Quarantined => return Err(GateError::Quarantined),
            _ => return Err(GateError::WrongLease),
        };
        let exact = evidence.as_ref().is_some_and(|value| value == &active.evidence);
        // No write, no response and no alternate connection. Drop the
        // consumed socket before admitting another operation.
        drop(reply);
        if exact {
            self.last_settled = evidence.map(|value| value.current);
            self.state = State::Idle;
            Ok(FreshnessAbortDisposition::Contained)
        } else {
            self.state = State::Quarantined;
            Ok(FreshnessAbortDisposition::Quarantined)
        }
    }

    /// Uncertain final readback cannot release the read-only lease.
    fn quarantine_freshness(&mut self, lease: FreshnessLease) -> Result<(), GateError> {
        match &self.state {
            State::Freshness(active) if active.lease == lease => {},
            State::Quarantined => return Err(GateError::Quarantined),
            _ => return Err(GateError::WrongLease),
        }
        self.state = State::Quarantined;
        Ok(())
    }

    fn active(&mut self, lease: Lease) -> Result<&mut Active, GateError> {
        match &mut self.state {
            State::Active(active) if active.lease == lease => Ok(active),
            State::Quarantined => Err(GateError::Quarantined),
            _ => Err(GateError::WrongLease),
        }
    }

    /// Mark before attempting the external journal write. Cancellation
    /// from this point cannot release an apparently untouched lease.
    pub fn begin_prepare(&mut self, lease: Lease, transaction: Id) -> Result<(), GateError> {
        let active = self.active(lease)?;
        if !matches!(active.phase, Phase::Acquired) { return Err(GateError::WrongPhase); }
        if !nonzero(&transaction) { return Err(GateError::InvalidPlan); }
        active.phase = Phase::Preparing(transaction);
        Ok(())
    }

    /// The adapter must call after durable prepare. An ambiguous/mismatched
    /// prepare readback must quarantine, because disk might contain pending work.
    pub fn prepared(&mut self, lease: Lease, evidence: PreparedReadback) -> Result<(), GateError> {
        let active = self.active(lease)?;
        let Phase::Preparing(transaction) = active.phase else { return Err(GateError::WrongPhase); };
        if transaction != evidence.transaction || evidence.plan != active.plan {
            self.state = State::Quarantined;
            return Err(GateError::InvalidEvidence);
        }
        active.phase = Phase::Prepared(evidence.transaction);
        Ok(())
    }

    /// Marks dispatch BEFORE returning the single exact delta. An apply error
    /// or cancellation cannot make this method return the delta a second time.
    pub fn take_dispatch(&mut self, lease: Lease, transaction: Id) -> Result<PeerDelta, GateError> {
        let active = self.active(lease)?;
        match active.phase {
            Phase::Prepared(id) if id == transaction => {
                active.phase = Phase::Dispatched(id);
                Ok(active.plan.delta)
            }
            _ => Err(GateError::WrongPhase),
        }
    }

    /// Only after the real adapter establishes terminal fencing; no callback
    /// can substitute a wrong transaction or different public roster.
    /// A prepared but undispatched transaction can only roll back.
    pub fn terminal(&mut self, lease: Lease, evidence: TerminalReadback) -> Result<Resolution, GateError> {
        let active = self.active(lease)?;
        let (id, dispatched) = match active.phase {
            Phase::Prepared(id) => (id, false),
            Phase::Dispatched(id) => (id, true),
            _ => return Err(GateError::WrongPhase),
        };
        let resolution = if evidence.transaction != id {
            None
        } else if evidence.inventory == active.plan.before {
            Some(Resolution::RolledBack)
        } else if dispatched && evidence.inventory == active.plan.after {
            Some(Resolution::Committed)
        } else {
            None
        };
        let Some(resolution) = resolution else {
            self.state = State::Quarantined;
            return Err(GateError::InvalidEvidence);
        };
        let mut expected = evidence.inventory;
        expected.revision += 1; // request/proposal already rejects u64::MAX
        active.phase = Phase::Terminal(id, resolution, expected);
        Ok(resolution)
    }

    /// A terminal observation alone cannot release the writer lease.
    /// Require exact durable settlement readback, including revision bump.
    pub fn settled(&mut self, lease: Lease, evidence: SettledReadback) -> Result<(), GateError> {
        let active = self.active(lease)?;
        let Phase::Terminal(id, resolution, expected) = &active.phase else {
            return Err(GateError::WrongPhase);
        };
        if evidence.transaction != *id || evidence.request_id != active.plan.request.request_id()
            || evidence.resolution != *resolution || evidence.current != *expected
        {
            self.state = State::Quarantined;
            return Err(GateError::InvalidEvidence);
        }
        active.phase = Phase::Settled;
        self.last_settled = Some(evidence.current);
        Ok(())
    }

    /// Call on any ambiguous I/O/fence failure, including ambiguous prepare
    /// before acknowledgement. No in-process reset: require external recovery.
    pub fn quarantine(&mut self, lease: Lease) -> Result<(), GateError> {
        self.active(lease)?;
        self.state = State::Quarantined;
        Ok(())
    }

    /// A failed/canceled lease must not silently become available after prepare.
    /// The trusted adapter must mark begin_prepare BEFORE any journal write.
    /// Release during preparing or any unsettled phase quarantines.
    pub(crate) fn release(&mut self, lease: Lease) -> Result<(), GateError> {
        let active = self.active(lease)?;
        if !matches!(active.phase, Phase::Acquired | Phase::Settled) {
            self.state = State::Quarantined;
            return Err(GateError::Quarantined);
        }
        self.state = State::Idle;
        #[cfg(unix)]
        drop(self.process_fence.take());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Peer, FRAME_LEN};

    fn request() -> UntrustedRequest {
        let mut frame = [0; FRAME_LEN];
        frame[..4].copy_from_slice(b"SAPO");
        frame[4] = 1;
        frame[5] = 1;
        frame[8..24].fill(1);
        frame[24..40].fill(2);
        frame[40..56].fill(3);
        frame[56..64].copy_from_slice(&7u64.to_be_bytes());
        frame[64..96].fill(42);
        frame[96..128].fill(9);
        UntrustedRequest::decode(&frame).unwrap()
    }

    fn before() -> PublicRoster {
        PublicRoster::new([42; 32], [2; 16], [3; 16], 7,
            vec![Peer::new([8; 32], 2).unwrap()]).unwrap()
    }

    fn acquire(gate: &mut OwnerGate) -> (Lease, Plan) {
        gate.acquire(request(), before()).unwrap()
    }

    fn prepare(gate: &mut OwnerGate, lease: Lease, plan: &Plan) {
        gate.begin_prepare(lease, [4; 16]).unwrap();
        gate.prepared(lease, PreparedReadback { transaction: [4; 16], plan: plan.clone() }).unwrap();
    }

    fn finish(gate: &mut OwnerGate, lease: Lease, plan: &Plan, resolution: Resolution) {
        let mut roster = if resolution == Resolution::Committed { plan.after.clone() } else { plan.before.clone() };
        roster.revision += 1;
        gate.settled(lease, SettledReadback {
            transaction: [4; 16], request_id: request().request_id(), resolution, current: roster,
        }).unwrap();
        gate.release(lease).unwrap();
    }

    #[cfg(unix)]
    fn fence_fixture() -> (std::path::PathBuf, u32) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // macOS exposes the temporary directory through a non-canonical
        // /var alias on some runners. ProcessFence intentionally rejects
        // aliases, so fixtures must pass the canonical parent path too.
        let root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let path = root.join(format!(
            "sa-owner-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        (path, uid)
    }

    #[cfg(unix)]
    #[test]
    fn process_fence_is_retained_until_transaction_settlement_and_release() {
        use crate::process_fence::{FenceError, ProcessFence};
        use std::{os::unix::net::UnixStream, time::Duration};

        let (directory, uid) = fence_fixture();
        let (server, _client) = UnixStream::pair().unwrap();
        let authorized = crate::local_auth::AuthorizedRequest::fixture(
            request(), server, std::time::Instant::now() + Duration::from_secs(5));
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let _plan = gate.with_fenced_mutation(
            &directory, uid, Duration::from_secs(1), authorized,
            || {
                assert!(matches!(
                    ProcessFence::acquire(&directory, uid, Duration::from_millis(40)),
                    Err(FenceError::TimedOut)
                ), "authoritative capture must run after OS fence acquisition");
                Ok::<_, ()>(before())
            },
            |gate, lease, plan, _reply| {
                prepare(gate, lease, &plan);
                assert!(gate.take_dispatch(lease, [4; 16])? == plan.delta());
                assert_eq!(gate.terminal(lease, TerminalReadback {
                    transaction: [4; 16], inventory: plan.after().clone(),
                })?, Resolution::Committed);
                let mut committed = plan.after().clone();
                committed.revision += 1;
                gate.settled(lease, SettledReadback {
                    transaction: [4; 16], request_id: request().request_id(),
                    resolution: Resolution::Committed, current: committed,
                })?;
                // The response must be completed inside this callback. The
                // process fence remains held until callback return + release.
                assert!(matches!(
                    ProcessFence::acquire(&directory, uid, Duration::from_millis(40)),
                    Err(FenceError::TimedOut)
                ));
                Ok::<Plan, GateError>(plan)
            }).unwrap();

        let next_owner = ProcessFence::acquire(&directory, uid, Duration::from_secs(1))
            .expect("successful settlement, response callback and release must release OS fence");
        drop(next_owner);
        drop(gate);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn successful_callback_without_terminal_settlement_quarantines_and_keeps_lock() {
        use crate::process_fence::{FenceError, ProcessFence};
        use std::{os::unix::net::UnixStream, time::Duration};

        let (directory, uid) = fence_fixture();
        let (server, _client) = UnixStream::pair().unwrap();
        let authorized = crate::local_auth::AuthorizedRequest::fixture(
            request(), server, std::time::Instant::now() + Duration::from_secs(5));
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let result = gate.with_fenced_mutation(
            &directory, uid, Duration::from_secs(1), authorized,
            || Ok::<_, ()>(before()),
            |gate, lease, plan, _reply| {
                prepare(gate, lease, &plan);
                gate.take_dispatch(lease, [4; 16])?;
                gate.terminal(lease, TerminalReadback {
                    transaction: [4; 16], inventory: plan.after().clone(),
                })?;
                // Deliberately omit durable settlement readback.
                Ok::<(), GateError>(())
            });
        assert!(matches!(result, Err(FencedMutationError::Gate(GateError::Quarantined))));
        assert!(matches!(gate.state, State::Quarantined));
        assert!(matches!(
            ProcessFence::acquire(&directory, uid, Duration::from_millis(40)),
            Err(FenceError::TimedOut)
        ), "an incomplete terminal transaction must not release its OS fence");
        drop(gate);
        let recovered = ProcessFence::acquire(&directory, uid, Duration::from_secs(1))
            .expect("process exit releases the fence for startup reconciliation");
        drop(recovered);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn panic_quarantines_and_retains_process_fence_until_gate_drop() {
        use crate::process_fence::{FenceError, ProcessFence};
        use std::{os::unix::net::UnixStream, time::Duration};

        let (directory, uid) = fence_fixture();
        let (server, _client) = UnixStream::pair().unwrap();
        let authorized = crate::local_auth::AuthorizedRequest::fixture(
            request(), server, std::time::Instant::now() + Duration::from_secs(5));
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = gate.with_fenced_mutation(
                &directory, uid, Duration::from_secs(1), authorized,
                || Ok::<_, ()>(before()),
                |_gate, _lease, _plan, _reply| -> Result<(), ()> {
                    panic!("simulated owner interruption after acquisition");
                });
        }));
        assert!(result.is_err());
        assert!(matches!(gate.state, State::Quarantined));
        assert!(matches!(
            ProcessFence::acquire(&directory, uid, Duration::from_millis(40)),
            Err(FenceError::TimedOut)
        ), "uncertain owner state must retain the OS fence");
        drop(gate);
        let recovered = ProcessFence::acquire(&directory, uid, Duration::from_secs(1))
            .expect("dropping the failed owner releases the lock for startup reconciliation");
        drop(recovered);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn committed_path_holds_lease_until_exact_durable_settlement() {
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let (lease, plan) = acquire(&mut gate);
        assert!(matches!(gate.acquire(request(), before()), Err(GateError::Busy)));
        assert!(matches!(gate.take_dispatch(lease, [4; 16]), Err(GateError::WrongPhase)));
        prepare(&mut gate, lease, &plan);
        assert!(matches!(gate.take_dispatch(lease, [5; 16]), Err(GateError::WrongPhase)));
        assert!(gate.take_dispatch(lease, [4; 16]).unwrap() == plan.delta());
        assert!(matches!(gate.take_dispatch(lease, [4; 16]), Err(GateError::WrongPhase)));
        assert_eq!(gate.terminal(lease, TerminalReadback {
            transaction: [4; 16], inventory: plan.after.clone(),
        }).unwrap(), Resolution::Committed);
        assert!(matches!(gate.acquire(request(), before()), Err(GateError::Busy)));
        finish(&mut gate, lease, &plan, Resolution::Committed);
        assert!(matches!(gate.acquire(request(), before()), Err(GateError::InvalidPlan)));
        let mut fresh = plan.after.clone();
        fresh.revision += 1;
        let mut next_request = request();
        next_request.revision = fresh.revision;
        next_request.client = [10; 32];
        next_request.request_id = [11; 16];
        let (next, _) = gate.acquire(next_request, fresh).unwrap();
        assert_ne!(next, lease);
        assert_eq!(gate.release(lease), Err(GateError::WrongLease));
        gate.release(next).unwrap();
    }

    #[test]
    fn prepared_cancellation_requires_terminal_rollback_and_revision_bump() {
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let (lease, plan) = acquire(&mut gate);
        prepare(&mut gate, lease, &plan);
        assert_eq!(gate.terminal(lease, TerminalReadback {
            transaction: [4; 16], inventory: plan.before.clone(),
        }).unwrap(), Resolution::RolledBack);
        finish(&mut gate, lease, &plan, Resolution::RolledBack);
    }

    #[test]
    fn ambiguous_release_and_explicit_quarantine_block_new_work() {
        for stage in 0..4 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let (lease, plan) = acquire(&mut gate);
            if stage == 0 {
                gate.quarantine(lease).unwrap();
            } else {
                prepare(&mut gate, lease, &plan);
                if stage >= 2 { gate.take_dispatch(lease, [4; 16]).unwrap(); }
                if stage == 3 {
                    gate.terminal(lease, TerminalReadback {
                        transaction: [4; 16], inventory: plan.after.clone(),
                    }).unwrap();
                }
                assert_eq!(gate.release(lease), Err(GateError::Quarantined));
            }
            assert!(matches!(gate.acquire(request(), before()), Err(GateError::Quarantined)));
        }
    }

    #[test]
    fn wrong_or_undispatched_terminal_evidence_quarantines() {
        for mode in 0..4 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let (lease, plan) = acquire(&mut gate);
            prepare(&mut gate, lease, &plan);
            if mode != 0 { gate.take_dispatch(lease, [4; 16]).unwrap(); }
            let mut observed = plan.after.clone();
            if mode == 2 { observed.generation = [7; 16]; }
            if mode == 3 { observed.peers.clear(); }
            let id = if mode == 1 { [5; 16] } else { [4; 16] };
            assert_eq!(gate.terminal(lease, TerminalReadback { transaction: id, inventory: observed }),
                Err(GateError::InvalidEvidence));
            assert!(matches!(gate.acquire(request(), before()), Err(GateError::Quarantined)));
        }
    }

    #[test]
    fn stale_or_wrong_durable_settlement_quarantines() {
        for mode in 0..4 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let (lease, plan) = acquire(&mut gate);
            prepare(&mut gate, lease, &plan);
            gate.take_dispatch(lease, [4; 16]).unwrap();
            gate.terminal(lease, TerminalReadback {
                transaction: [4; 16], inventory: plan.after.clone(),
            }).unwrap();
            let mut roster = plan.after.clone();
            if mode != 0 { roster.revision += 1; }
            let result = gate.settled(lease, SettledReadback {
                transaction: if mode == 1 { [5; 16] } else { [4; 16] },
                request_id: if mode == 2 { [5; 16] } else { request().request_id() },
                resolution: if mode == 3 { Resolution::RolledBack } else { Resolution::Committed },
                current: roster,
            });
            assert_eq!(result, Err(GateError::InvalidEvidence));
            assert!(matches!(gate.acquire(request(), before()), Err(GateError::Quarantined)));
        }
    }

    #[test]
    fn prepare_attempt_without_acknowledgement_cannot_release() {
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let (lease, plan) = acquire(&mut gate);
        assert_eq!(gate.prepared(lease, PreparedReadback { transaction: [4; 16], plan: plan.clone() }),
            Err(GateError::WrongPhase));
        gate.begin_prepare(lease, [4; 16]).unwrap();
        assert!(matches!(gate.take_dispatch(lease, [4; 16]), Err(GateError::WrongPhase)));
        assert_eq!(gate.release(lease), Err(GateError::Quarantined));
        assert!(matches!(gate.acquire(request(), before()), Err(GateError::Quarantined)));
    }

    #[test]
    fn wrong_prepare_or_generation_refused() {
        let mut wrong = OwnerGate::new([7; 16]).unwrap();
        assert!(matches!(wrong.acquire(request(), before()), Err(GateError::InvalidPlan)));
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let (lease, mut plan) = acquire(&mut gate);
        plan.after.peers.clear();
        gate.begin_prepare(lease, [4; 16]).unwrap();
        assert_eq!(gate.prepared(lease, PreparedReadback { transaction: [4; 16], plan }),
            Err(GateError::InvalidEvidence));
        assert!(matches!(gate.acquire(request(), before()), Err(GateError::Quarantined)));
    }
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    use crate::{freshness, Peer};
    use std::time::{Duration, Instant};

    fn fixture() -> (freshness::FreshnessRequest, FreshnessReadback) {
        let request = freshness::FreshnessRequest::decode(&freshness::frame()).unwrap();
        let prior = PublicRoster::new([42; 32], [2; 16], [3; 16], 7,
            vec![Peer::new([8; 32], 2).unwrap()]).unwrap();
        let current = PublicRoster::new([42; 32], [2; 16], [3; 16], 8,
            vec![Peer::new([8; 32], 2).unwrap(), Peer::new([9; 32], 3).unwrap()]).unwrap();
        (request, FreshnessReadback { prior, current, request_id: [1; 16],
            transaction: [4; 16], slot: 3, pending: false })
    }
    fn expiry() -> Instant { Instant::now() + Duration::from_secs(10) }

    #[test]
    fn freshness_excludes_mutation_and_other_freshness_until_exact_finish() {
        let (request, evidence) = fixture();
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let lease = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
        assert!(matches!(gate.acquire(*request.original(), evidence.prior.clone()), Err(GateError::Busy)));
        assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Busy)));
        gate.finish_freshness(lease, evidence.clone()).unwrap();
        assert!(matches!(gate.finish_freshness(lease, evidence.clone()), Err(GateError::WrongLease)));
        let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
        assert_ne!(next, lease);
        gate.finish_freshness(next, evidence).unwrap();
    }

    #[test]
    fn pending_wrong_receipt_and_stale_roster_refused() {
        let (request, evidence) = fixture();
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        for mode in 0..6 {
            let mut bad = evidence.clone();
            match mode {
                0 => bad.pending = true,
                1 => bad.request_id = [7; 16],
                2 => bad.transaction = [0; 16],
                3 => bad.slot = 4,
                4 => bad.current.revision += 1,
                _ => bad.current.peers.pop().map(|_| ()).unwrap(),
            }
            assert!(matches!(gate.acquire_freshness_inner(request, bad, expiry()), Err(GateError::InvalidEvidence)));
        }
        assert!(matches!(gate.acquire_freshness_inner(request, evidence, Instant::now()), Err(GateError::InvalidEvidence)));
    }

    #[test]
    fn drift_or_ambiguous_readback_quarantines_both_operations() {
        let (request, evidence) = fixture();
        for drift in [true, false] {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let lease = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
            if drift {
                let mut bad = evidence.clone();
                bad.current.revision += 1;
                assert_eq!(gate.finish_freshness(lease, bad), Err(GateError::InvalidEvidence));
            } else { gate.quarantine_freshness(lease).unwrap(); }
            assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Quarantined)));
            assert!(matches!(gate.acquire(*request.original(), evidence.prior.clone()), Err(GateError::Quarantined)));
        }
    }

    #[test]
    fn mutation_excludes_freshness_and_expired_finish_discards_response() {
        let (request, evidence) = fixture();
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let (mutation, _) = gate.acquire(*request.original(), evidence.prior.clone()).unwrap();
        assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Busy)));
        gate.release(mutation).unwrap();
        let lease = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
        if let State::Freshness(active) = &mut gate.state { active.expires = Instant::now(); }
        assert_eq!(gate.finish_freshness(lease, evidence.clone()), Err(GateError::Expired));
        let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
        gate.finish_freshness(next, evidence).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reply_only_after_exact_finish_on_bound_connection() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (request, evidence) = fixture();
        for drift in [false, true] {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let expires = expiry();
            let lease = gate.acquire_freshness_inner(request, evidence.clone(), expires).unwrap();
            let (socket, mut client) = UnixStream::pair().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let reply = FreshnessReply { lease, stream: socket, expires };
            let mut final_evidence = evidence.clone();
            if drift { final_evidence.slot = 4; }
            let result = gate.finish_freshness_and_reply(reply, final_evidence, b"public response");
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            if drift {
                assert_eq!(result, Err(FreshnessReplyError::Gate(GateError::InvalidEvidence)));
                assert!(bytes.is_empty());
            } else {
                assert_eq!(result, Ok(()));
                assert_eq!(&bytes[..4], &15u32.to_be_bytes());
                assert_eq!(&bytes[4..], b"public response");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn abort_consumes_reply_and_only_exact_evidence_releases() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (request, evidence) = fixture();
        for mode in 0..4 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let expires = expiry();
            let lease = gate.acquire_freshness_inner(request, evidence.clone(), expires).unwrap();
            let (socket, mut client) = UnixStream::pair().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let reply = FreshnessReply { lease, stream: socket, expires };
            let mut final_evidence = evidence.clone();
            if mode == 1 { final_evidence.slot = 4; }
            if mode == 3 {
                if let State::Freshness(active) = &mut gate.state { active.expires = Instant::now(); }
            }
            let result = gate.abort_freshness_and_close(reply,
                if mode == 2 { None } else { Some(final_evidence) });
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
            if mode == 1 || mode == 2 {
                assert_eq!(result, Ok(FreshnessAbortDisposition::Quarantined));
                assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Quarantined)));
                assert!(matches!(gate.acquire(*request.original(), evidence.prior.clone()), Err(GateError::Quarantined)));
            } else {
                assert_eq!(result, Ok(FreshnessAbortDisposition::Contained));
                let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
                assert_ne!(next, lease);
                gate.finish_freshness(next, evidence.clone()).unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn expired_reply_sends_no_bytes_but_drift_still_quarantines() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (request, evidence) = fixture();
        for drift in [false, true] {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let expires = expiry();
            let lease = gate.acquire_freshness_inner(request, evidence.clone(), expires).unwrap();
            if let State::Freshness(active) = &mut gate.state { active.expires = Instant::now(); }
            let (socket, mut client) = UnixStream::pair().unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let reply = FreshnessReply { lease, stream: socket, expires };
            let mut final_evidence = evidence.clone();
            if drift { final_evidence.slot = 4; }
            let result = gate.finish_freshness_and_reply(reply, final_evidence, b"public response");
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
            if drift {
                assert_eq!(result, Err(FreshnessReplyError::Gate(GateError::InvalidEvidence)));
                assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Quarantined)));
            } else {
                assert_eq!(result, Err(FreshnessReplyError::Gate(GateError::Expired)));
                let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
                gate.finish_freshness(next, evidence.clone()).unwrap();
            }
        }
    }

    #[cfg(unix)]
    fn transaction_fixture<'a>(gate: &'a mut OwnerGate, request: freshness::FreshnessRequest,
        evidence: FreshnessReadback) -> (FreshnessTransaction<'a>, std::os::unix::net::UnixStream)
    {
        let expires = expiry();
        let lease = gate.acquire_freshness_inner(request, evidence, expires).unwrap();
        let (socket, client) = std::os::unix::net::UnixStream::pair().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (FreshnessTransaction { gate, request, reply: Some(FreshnessReply {
            lease, stream: socket, expires }), terminal: false }, client)
    }

    #[cfg(unix)]
    #[test]
    fn abandoned_transaction_closes_without_bytes_and_quarantines() {
        use std::io::Read;
        let (request, evidence) = fixture();
        for unwind in [false, true] {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let (transaction, mut client) = transaction_fixture(&mut gate, request, evidence.clone());
            assert_eq!(transaction.request().nonce(), request.nonce());
            if unwind {
                assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _transaction = transaction;
                    panic!("synthetic adapter failure");
                })).is_err());
            } else { drop(transaction); }
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
            assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Quarantined)));
            assert!(matches!(gate.acquire(*request.original(), evidence.prior.clone()), Err(GateError::Quarantined)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn transaction_terminal_results_preserve_containment() {
        use std::io::Read;
        let (request, evidence) = fixture();
        for mode in 0..4 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let (transaction, mut client) = transaction_fixture(&mut gate, request, evidence.clone());
            match mode {
                0 => assert_eq!(transaction.finish(evidence.clone(), b"ok"), Ok(())),
                1 => assert_eq!(transaction.abort(Some(evidence.clone())), Ok(FreshnessAbortDisposition::Contained)),
                2 => assert_eq!(transaction.abort(None), Ok(FreshnessAbortDisposition::Quarantined)),
                _ => assert_eq!(transaction.finish(evidence.clone(), b""),
                    Err(FreshnessReplyError::Transport(crate::stream::WriteError::InvalidLength))),
            }
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            if mode == 0 { assert_eq!(bytes, [0, 0, 0, 2, b'o', b'k']); }
            else { assert!(bytes.is_empty()); }
            let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry());
            if mode < 2 { gate.finish_freshness(next.unwrap(), evidence.clone()).unwrap(); }
            else { assert!(matches!(next, Err(GateError::Quarantined))); }
        }
    }


    #[cfg(unix)]
    struct ServiceFixture {
        initial: FreshnessObservation,
        final_observation: Result<FreshnessObservation, FreshnessBackendFailure>,
        response: Result<Vec<u8>, FreshnessBackendFailure>,
        calls: Vec<&'static str>,
        panic_on_sign: bool,
        panic_on_initial: bool,
    }

    #[cfg(unix)]
    impl FreshnessBackend for ServiceFixture {
        fn observe(&mut self, request: &freshness::FreshnessRequest, _: Instant)
            -> Result<FreshnessObservation, FreshnessBackendFailure>
        {
            assert_eq!(request.nonce(), [5; 32]);
            if self.calls.is_empty() {
                self.calls.push("initial");
                if self.panic_on_initial { panic!("synthetic readback failure"); }
                Ok(self.initial.clone())
            } else {
                self.calls.push("final");
                self.final_observation.clone()
            }
        }

        fn sign_and_verify(&mut self, request: &freshness::FreshnessRequest,
            initial: &FreshnessObservation, _: Instant) -> Result<Vec<u8>, FreshnessBackendFailure>
        {
            assert_eq!(request.nonce(), [5; 32]);
            assert!(*initial == self.initial);
            self.calls.push("sign");
            if self.panic_on_sign { panic!("synthetic signer failure"); }
            self.response.clone()
        }
    }

    #[cfg(unix)]
    fn service_fixture(evidence: FreshnessReadback) -> ServiceFixture {
        let initial = FreshnessObservation { readback: evidence, signing_public_key: [17; 32] };
        ServiceFixture { initial: initial.clone(), final_observation: Ok(initial),
            response: Ok(b"public response".to_vec()), calls: vec![], panic_on_sign: false, panic_on_initial: false }
    }

    #[cfg(unix)]
    fn service_socket(request: freshness::FreshnessRequest, expires: Instant)
        -> (crate::local_auth::AuthorizedFreshness, std::os::unix::net::UnixStream)
    {
        let (socket, client) = std::os::unix::net::UnixStream::pair().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (crate::local_auth::AuthorizedFreshness::fixture(request, socket, expires), client)
    }

    #[cfg(unix)]
    #[test]
    fn service_only_delivers_after_exact_final_observation() {
        use std::io::Read;
        let (request, evidence) = fixture();
        for mode in 0..7 {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let mut backend = service_fixture(evidence.clone());
            match mode {
                1 => backend.response = Err(FreshnessBackendFailure),
                2 => backend.response = Ok(vec![0; crate::stream::MAX_FRESHNESS_RESPONSE + 1]),
                3 => backend.final_observation.as_mut().unwrap().signing_public_key = [18; 32],
                4 => backend.final_observation.as_mut().unwrap().readback.slot = 4,
                5 => backend.final_observation = Err(FreshnessBackendFailure),
                6 => backend.initial.signing_public_key = [0; 32],
                _ => {},
            }
            let (authorized, mut client) = service_socket(request, expiry());
            let result = gate.serve_freshness(authorized, &mut backend);
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            if mode == 0 {
                assert_eq!(result, FreshnessServiceResult::Delivered);
                assert_eq!(&bytes[..4], &15u32.to_be_bytes());
                assert_eq!(&bytes[4..], b"public response");
            } else {
                assert!(bytes.is_empty());
                assert_eq!(result, if mode < 3 { FreshnessServiceResult::Contained }
                    else { FreshnessServiceResult::Quarantined });
            }
            if mode == 6 { assert_eq!(backend.calls, ["initial"]); }
            else { assert_eq!(backend.calls, ["initial", "sign", "final"]); }
            let next = gate.acquire_freshness_inner(request, evidence.clone(), expiry());
            if mode < 3 { gate.finish_freshness(next.unwrap(), evidence.clone()).unwrap(); }
            else { assert!(matches!(next, Err(GateError::Quarantined))); }
        }
    }

    #[cfg(unix)]
    #[test]
    fn service_expired_busy_and_quarantined_refuse_before_callbacks() {
        use std::io::Read;
        let (request, evidence) = fixture();
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let mut backend = service_fixture(evidence.clone());
        let (expired, mut client) = service_socket(request, Instant::now());
        assert_eq!(gate.serve_freshness(expired, &mut backend), FreshnessServiceResult::Refused(GateError::Expired));
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        assert!(bytes.is_empty());
        let lease = gate.acquire_freshness_inner(request, evidence.clone(), expiry()).unwrap();
        for expected in [GateError::Busy, GateError::Quarantined] {
            let (authorized, mut client) = service_socket(request, expiry());
            assert_eq!(gate.serve_freshness(authorized, &mut backend), FreshnessServiceResult::Refused(expected));
            client.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
            if expected == GateError::Busy { gate.quarantine_freshness(lease).unwrap(); }
        }
        assert!(backend.calls.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn service_backend_unwind_closes_and_quarantines() {
        use std::io::Read;
        let (request, evidence) = fixture();
        for initial in [true, false] {
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let mut backend = service_fixture(evidence.clone());
            backend.panic_on_initial = initial;
            backend.panic_on_sign = !initial;
            let (authorized, mut client) = service_socket(request, expiry());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                gate.serve_freshness(authorized, &mut backend)
            }));
            assert!(result.is_err());
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
            assert!(matches!(gate.acquire_freshness_inner(request, evidence.clone(), expiry()), Err(GateError::Quarantined)));
        }
    }

}

#[cfg(all(test, unix))]
mod continuation_tests {
    use super::*;
    use crate::{freshness, Peer};
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    struct Backend {
        initial: FreshnessObservation,
        observations: usize,
        terminal_calls: usize,
        drift: bool,
        reject: bool,
        settlement_calls: usize,
        settlement: Option<Vec<u8>>,
    }

    impl ContinuationBackend for Backend {
        fn observe(&mut self, _: &freshness::ContinuationRequest, _: Instant)
            -> Result<FreshnessObservation, FreshnessBackendFailure>
        {
            self.observations += 1;
            let mut current = self.initial.clone();
            if self.drift && self.observations == 3 { current.signing_public_key = [99; 32]; }
            Ok(current)
        }
        fn issue_grant(&mut self, request: &freshness::ContinuationRequest, lease: Id,
            _: &FreshnessObservation, _: Instant) -> Result<Vec<u8>, FreshnessBackendFailure>
        {
            assert_eq!(request.freshness().nonce(), [5; 32]);
            assert_eq!(lease, [11; 16]);
            Ok(b"fixture grant".to_vec())
        }
        fn verify_terminal(&mut self, _: &freshness::ContinuationRequest, lease: Id,
            _: &FreshnessObservation, grant: &[u8], ack: &[u8], _: Instant)
            -> Result<(), FreshnessBackendFailure>
        {
            self.terminal_calls += 1;
            assert_eq!(lease, [11; 16]);
            assert_eq!(grant, b"fixture grant");
            // Fixture only: real backend must verify cryptographic proof.
            if self.reject || ack != b"fixture terminal" { Err(FreshnessBackendFailure) }
            else { Ok(()) }
        }
        fn settle_terminal(&mut self, request: &freshness::ContinuationRequest, lease: Id,
            initial: &FreshnessObservation, grant: &[u8], ack: &[u8], expires: Instant)
            -> Result<Vec<u8>, FreshnessBackendFailure>
        {
            self.settlement_calls += 1;
            self.verify_terminal(request, lease, initial, grant, ack, expires)?;
            self.settlement.clone().ok_or(FreshnessBackendFailure)
        }
    }

    fn fixture() -> (freshness::ContinuationRequest, Backend) {
        let mut frame = freshness::frame();
        frame[..4].copy_from_slice(b"SAPC");
        let request = freshness::ContinuationRequest::decode(&frame).unwrap();
        let prior = PublicRoster::new([42; 32], [2; 16], [3; 16], 7,
            vec![Peer::new([8; 32], 2).unwrap()]).unwrap();
        let current = PublicRoster::new([42; 32], [2; 16], [3; 16], 8,
            vec![Peer::new([8; 32], 2).unwrap(), Peer::new([9; 32], 3).unwrap()]).unwrap();
        (request, Backend { initial: FreshnessObservation { readback: FreshnessReadback {
            prior, current, request_id: [1; 16], transaction: [4; 16], slot: 3, pending: false
        }, signing_public_key: [7; 32] }, observations: 0, terminal_calls: 0, drift: false, reject: false,
            settlement_calls: 0, settlement: None })
    }

    #[test]
    fn same_connection_terminal_verification_or_quarantine() {
        for mode in 0..5 {
            let (request, mut backend) = fixture();
            backend.drift = mode == 2;
            backend.reject = mode == 1;
            let (server, mut client) = UnixStream::pair().unwrap();
            let expiry = Instant::now() + Duration::from_secs(3);
            let authorized = crate::local_auth::AuthorizedContinuation::fixture(request, [11; 16], server, expiry);
            let thread = std::thread::spawn(move || {
                client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut prefix = [0u8; 8];
                client.read_exact(&mut prefix).unwrap();
                assert_eq!(&prefix[..4], b"SACG");
                let mut bytes = vec![0; u32::from_be_bytes(prefix[4..].try_into().unwrap()) as usize];
                client.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, b"fixture grant");
                if mode == 3 { return; } // disconnect without terminal frame
                let ack = b"fixture terminal";
                client.write_all(b"SACA").unwrap();
                client.write_all(&(ack.len() as u32).to_be_bytes()).unwrap();
                client.write_all(ack).unwrap();
                if mode == 4 { client.write_all(b"x").unwrap(); }
                client.shutdown(Shutdown::Write).unwrap();
                let mut tail = Vec::new();
                client.read_to_end(&mut tail).unwrap();
                assert!(tail.is_empty());
            });
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let result = gate.serve_continuation(authorized, &mut backend);
            thread.join().unwrap();
            if mode == 0 {
                assert_eq!(result, ContinuationResult::VerifiedTerminal);
                assert!(matches!(gate.state, State::Idle));
                assert_eq!(backend.observations, 3);
                assert_eq!(backend.terminal_calls, 1);
            } else {
                assert_eq!(result, ContinuationResult::Quarantined);
                assert!(matches!(gate.state, State::Quarantined));
                assert!(matches!(gate.acquire_freshness_inner(*request.freshness(),
                    backend.initial.readback.clone(), Instant::now() + Duration::from_secs(1)),
                    Err(GateError::Quarantined)));
                if mode >= 3 { assert_eq!(backend.terminal_calls, 0); }
            }
        }
    }

    #[test]
    fn missing_terminal_eof_expires_and_quarantines() {
        let (request, mut backend) = fixture();
        let (server, mut client) = UnixStream::pair().unwrap();
        let expires = Instant::now() + Duration::from_millis(300);
        let auth = crate::local_auth::AuthorizedContinuation::fixture(request, [11; 16], server, expires);
        let worker = std::thread::spawn(move || {
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut grant = [0u8; 21];
            client.read_exact(&mut grant).unwrap();
            assert_eq!(&grant[..8], b"SACG\x00\x00\x00\x0d");
            client.write_all(b"SACA\x00\x00\x00\x10fixture terminal").unwrap();
            // Never half-close: keep the socket alive until server closes it.
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).unwrap();
            assert!(tail.is_empty());
        });
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        assert_eq!(gate.serve_continuation(auth, &mut backend), ContinuationResult::Quarantined);
        worker.join().unwrap();
        assert_eq!(backend.terminal_calls, 0);
        assert!(matches!(gate.state, State::Quarantined));
    }

    #[test]
    fn backend_unwind_quarantines_and_closes_connection() {
        struct Panicking(Backend);
        impl ContinuationBackend for Panicking {
            fn observe(&mut self, request: &freshness::ContinuationRequest, expires: Instant)
                -> Result<FreshnessObservation, FreshnessBackendFailure>
            {
                self.0.observe(request, expires)
            }
            fn issue_grant(&mut self, _: &freshness::ContinuationRequest, _: Id,
                _: &FreshnessObservation, _: Instant) -> Result<Vec<u8>, FreshnessBackendFailure>
            { panic!("fixture backend panic") }
            fn verify_terminal(&mut self, _: &freshness::ContinuationRequest, _: Id,
                _: &FreshnessObservation, _: &[u8], _: &[u8], _: Instant)
                -> Result<(), FreshnessBackendFailure>
            { unreachable!() }
        }
        let (request, backend) = fixture();
        let (server, mut client) = UnixStream::pair().unwrap();
        let auth = crate::local_auth::AuthorizedContinuation::fixture(request, [11; 16], server,
            Instant::now() + Duration::from_secs(3));
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        let mut backend = Panicking(backend);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gate.serve_continuation(auth, &mut backend)
        }));
        assert!(result.is_err());
        assert!(matches!(gate.state, State::Quarantined));
        // Darwin may reject SO_RCVTIMEO once the opposite descriptor
        // is gone. Use bounded nonblocking read instead of setting a
        // socket timeout after the closure we are trying to verify.
        client.set_nonblocking(true).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(crate::stream::read_response_before(&mut client, &mut byte,
            Instant::now() + Duration::from_secs(1)), Ok(0));
    }

    #[test]
    fn expired_approval_refused_before_observation() {
        let (request, mut backend) = fixture();
        let (server, _client) = UnixStream::pair().unwrap();
        let auth = crate::local_auth::AuthorizedContinuation::fixture(request, [11; 16], server, Instant::now());
        let mut gate = OwnerGate::new([2; 16]).unwrap();
        assert_eq!(gate.serve_continuation(auth, &mut backend), ContinuationResult::Refused(GateError::Expired));
        assert_eq!(backend.observations, 0);
        assert!(matches!(gate.state, State::Idle));
    }

    #[test]
    fn settlement_required_delivers_only_bounded_receipt_after_terminal_verification() {
        for mode in 0..6 {
            let (request, mut backend) = fixture();
            backend.settlement = match mode {
                1 => None,
                2 => Some(vec![]),
                3 => Some(vec![0; crate::stream::MAX_FRESHNESS_RESPONSE + 1]),
                _ => Some(b"fixture signed settlement".to_vec()),
            };
            backend.reject = mode == 4;
            backend.drift = mode == 5;
            let (server, mut client) = UnixStream::pair().unwrap();
            let authorized = crate::local_auth::AuthorizedContinuation::fixture(request, [11; 16], server,
                Instant::now() + Duration::from_secs(3));
            let worker = std::thread::spawn(move || {
                client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut grant = [0u8; 21];
                client.read_exact(&mut grant).unwrap();
                assert_eq!(&grant[..8], b"SACG\x00\x00\x00\x0d");
                client.write_all(b"SACA\x00\x00\x00\x10fixture terminal").unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let mut tail = Vec::new();
                client.read_to_end(&mut tail).unwrap();
                tail
            });
            let mut gate = OwnerGate::new([2; 16]).unwrap();
            let result = gate.serve_settled_continuation(authorized, &mut backend);
            let tail = worker.join().unwrap();
            assert_eq!(backend.settlement_calls, 1);
            assert_eq!(backend.terminal_calls, 1);
            if mode == 0 {
                assert_eq!(result, ContinuationResult::DeliveredSettlement);
                assert_eq!(&tail[..4], b"SACS");
                assert_eq!(&tail[4..8], &(25u32.to_be_bytes()));
                assert_eq!(&tail[8..], b"fixture signed settlement");
                assert!(matches!(gate.state, State::Idle));
                assert_eq!(backend.observations, 4);
            } else {
                assert_eq!(result, ContinuationResult::Quarantined);
                assert!(tail.is_empty());
                assert!(matches!(gate.state, State::Quarantined));
            }
        }
    }

}
