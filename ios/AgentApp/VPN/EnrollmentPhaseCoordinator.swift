import Foundation

/// Coordinates local enrollment phases. A trusted upstream owner must
/// independently attest the exact current remote lease on every check.
/// This type cannot establish that lease itself.
final class EnrollmentPhaseCoordinator {
    struct Scope: Equatable {
        let expected: MacEnrollmentAddressReceipt.Expected
        let generation: UUID
        let leaseID: UUID
        let dispatchID: UUID
        let commitID: UUID
        let baselineDigest: String
    }
    enum Failure: Error, Equatable { case invalidScope, ownerChanged, cancelled, expired, busy }
    typealias Verify = () throws -> Void
    typealias Completion = (Result<Void, Error>) -> Void
    typealias Phase = (@escaping Verify, @escaping Completion) -> Void

    private enum Stage { case idle, native, publicProfile, done }
    private var stage: Stage = .idle
    private var cancelled = false
    private let now: () -> ContinuousClock.Instant
    private let io: NativeVPNOperations

    init(io: NativeVPNOperations = NativeVPNOperations(),
         now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) {
        self.io = io
        self.now = now
    }

    /// Typed entry: a fresh claim and independent current lease are
    /// required. No claim reconstruction or reservation replay.
    func run(claim: VerifiedEnrollmentReceiptPolicy.Claim, scope: Scope,
             deadline: ContinuousClock.Instant, readFence: @escaping () throws -> Scope,
             completed: @escaping Completion) {
        guard Thread.isMainThread else { completed(.failure(Failure.invalidScope)); return }
        guard claim.matches(scope.expected) else { completed(.failure(Failure.invalidScope)); return }
        let native = EnrollmentNativeCallbackOwner(io: io, now: now)
        let publicOwner = EnrollmentPublicCallbackOwner(io: io, now: now)
        run(scope: scope, deadline: deadline, readFence: readFence, native: { verify, reply in
            native.run(claim: claim, expected: scope.expected, generation: scope.generation,
                baselineDigest: scope.baselineDigest, dispatchID: scope.dispatchID,
                verifyOwner: verify, completed: reply)
        }, publish: { verify, reply in
            publicOwner.run(expected: scope.expected, generation: scope.generation,
                baselineDigest: scope.baselineDigest, dispatchID: scope.dispatchID, commitID: scope.commitID,
                verifyOwner: verify, completed: reply)
        }, completed: completed)
    }

    /// Cancellation invalidates future checks. Native callback owners
    /// retain their own pending OS operations until terminal drain.
    func cancel() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { self.cancel() }
            return
        }
        cancelled = true
    }

    /// Deterministic internal seam; neither phase can extend the upstream
    /// deadline or substitute a different lease on transition.
    func run(scope: Scope, deadline: ContinuousClock.Instant,
             readFence: @escaping () throws -> Scope, native: @escaping Phase,
             publish: @escaping Phase, completed: @escaping Completion) {
        guard Thread.isMainThread else { completed(.failure(Failure.invalidScope)); return }
        guard stage == .idle else { completed(.failure(Failure.busy)); return }
        stage = .native
        let zero = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
        func finish(_ result: Result<Void, Error>) {
            guard self.stage != .done else { return }
            self.stage = .done
            completed(result)
        }
        func verify() throws {
            guard Thread.isMainThread, self.stage != .done else { throw Failure.invalidScope }
            guard !self.cancelled else { throw Failure.cancelled }
            guard self.now() < deadline else { throw Failure.expired }
            guard try readFence() == scope else { throw Failure.ownerChanged }
            guard !self.cancelled else { throw Failure.cancelled }
            guard self.now() < deadline else { throw Failure.expired }
        }
        do {
            guard scope.generation != zero, scope.leaseID != zero, scope.dispatchID != zero,
                  scope.commitID != zero, scope.dispatchID != scope.commitID,
                  !scope.baselineDigest.isEmpty else { throw Failure.invalidScope }
            try verify()
            native(verify) { result in
                DispatchQueue.main.async {
                    guard self.stage == .native else { return }
                    do {
                        try result.get()
                        try verify()
                        self.stage = .publicProfile
                        try verify()
                        publish(verify) { result in
                            DispatchQueue.main.async {
                                guard self.stage == .publicProfile else { return }
                                do {
                                    try result.get()
                                    try verify()
                                    finish(.success(()))
                                } catch { finish(.failure(error)) }
                            }
                        }
                    } catch { finish(.failure(error)) }
                }
            }
        } catch { finish(.failure(error)) }
    }
}
