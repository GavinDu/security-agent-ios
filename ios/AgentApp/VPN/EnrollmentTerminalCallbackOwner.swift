import Foundation
import NetworkExtension

/// Read-only terminal recovery owner. Acquire custody before loadAll and
/// inspect the exact fresh disconnected native inventory while it remains
/// held. The independently authenticated remote owner is still required.
final class EnrollmentTerminalCallbackOwner {
    typealias Observation = EnrollmentTerminalObservationPolicy.VerifiedObservation
    private enum Stage { case idle, acquiring, waiting, inspecting, done }
    private var stage: Stage = .idle
    private var cancelled = false
    private var session: EnrollmentTerminalReadSession?
    private var deadline: ContinuousClock.Instant?
    private var completion: ((Result<Void, Error>) -> Void)?
    private var inspection: ((Observation) throws -> Void)?
    private let io: NativeVPNOperations
    private let now: () -> ContinuousClock.Instant

    init(io: NativeVPNOperations = NativeVPNOperations(),
         now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) {
        self.io = io
        self.now = now
    }

    /// The preparation carries the grant's immutable expected context,
    /// lease and commitment coordinates. Keep proof bytes private until
    /// the native read session has completed its post-inspection readback.
    func runProof(preparation: EnrollmentContinuationGrantPolicy.TerminalPreparation,
                  baselineDigest: String, readFence: @escaping () throws -> EnrollmentPhaseCoordinator.Scope,
                  completed: @escaping (Result<Data, Error>) -> Void) {
        let context = preparation.context
        let commitment = preparation.commitment
        let scope = EnrollmentPhaseCoordinator.Scope(expected: context.expected, generation: context.generation,
            leaseID: preparation.leaseID, dispatchID: commitment.dispatchID, commitID: commitment.commitID,
            baselineDigest: baselineDigest)
        let verifyOwner = {
            guard !baselineDigest.isEmpty, try readFence() == scope else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
        }
        run(expected: context.expected, generation: context.generation,
            baselineDigest: baselineDigest, dispatchID: commitment.dispatchID, commitID: commitment.commitID,
            deadline: preparation.deadline, verifyOwner: verifyOwner, inspect: { observation in
                try preparation.prepare(observation: observation, readPersistedPin: {
                    try SharedKeychain.readEnrollmentTerminalSigningPin(expected: context.expected)
                }, verifyOwner: verifyOwner)
            }, completed: { result in
                Self.completeProof(preparation: preparation, result: result, verifyOwner: verifyOwner, completed: completed)
            })
    }

    /// Deterministic seam uses the same callback owner, deadline and
    /// completion gate, without accessing real system preferences.
    func runProof(preparation: EnrollmentContinuationGrantPolicy.TerminalPreparation,
                  makeSession: () throws -> EnrollmentTerminalReadSession,
                  readPersistedPin: @escaping () throws -> Data, verifyOwner: @escaping () throws -> Void,
                  completed: @escaping (Result<Data, Error>) -> Void) {
        run(deadline: preparation.deadline, makeSession: makeSession, inspect: { observation in
            try preparation.prepare(observation: observation, readPersistedPin: readPersistedPin, verifyOwner: verifyOwner)
        }, completed: { result in
            Self.completeProof(preparation: preparation, result: result, verifyOwner: verifyOwner, completed: completed)
        })
    }

    /// The owner success is a local readback result, not remote settlement.
    /// Failure discards any prepared bytes, including a failed post-read.
    static func completeProof(preparation: EnrollmentContinuationGrantPolicy.TerminalPreparation,
                              result: Result<Void, Error>, verifyOwner: () throws -> Void,
                              completed: (Result<Data, Error>) -> Void) {
        do {
            try result.get()
            try verifyOwner()
            let bytes = try preparation.takePrepared()
            try verifyOwner()
            completed(.success(bytes))
        } catch {
            preparation.invalidate()
            completed(.failure(error))
        }
    }

    func run(expected: MacEnrollmentAddressReceipt.Expected, generation: UUID,
             baselineDigest: String, dispatchID: UUID, commitID: UUID,
             deadline: ContinuousClock.Instant, verifyOwner: @escaping () throws -> Void,
             inspect: @escaping (Observation) throws -> Void, completed: @escaping (Result<Void, Error>) -> Void) {
        run(deadline: deadline, makeSession: {
            try SharedKeychain.makeEnrollmentTerminalReadSession(expected: expected, generation: generation,
                baselineDigest: baselineDigest, dispatchID: dispatchID, commitID: commitID, verifyOwner: { [weak self] in
                    guard let self else { throw AgentConfigurationError.preferenceRecoveryRequired }
                    try self.check()
                    try verifyOwner()
                    try self.check()
                })
        }, inspect: inspect, completed: completed)
    }

    func run(deadline: ContinuousClock.Instant, makeSession: () throws -> EnrollmentTerminalReadSession,
             inspect: @escaping (Observation) throws -> Void, completed: @escaping (Result<Void, Error>) -> Void) {
        guard Thread.isMainThread else { completed(.failure(AgentConfigurationError.preferenceRecoveryRequired)); return }
        guard stage == .idle else { completed(.failure(ProfileSaveSequencer.TransactionError.busy)); return }
        stage = .acquiring
        completion = completed
        inspection = inspect
        self.deadline = min(deadline, now().advanced(by: .seconds(30)))
        do {
            try check()
            session = try makeSession()
            try check()
            stage = .waiting
            guard let limit = self.deadline else { throw AgentConfigurationError.preferenceRecoveryRequired }
            let remaining = now().duration(to: limit).components
            let seconds = max(0, Double(remaining.seconds) + Double(remaining.attoseconds) / 1e18)
            io.schedule(seconds) { [weak self] in
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.stage == .waiting else { return }
                    self.finish(.failure(ProfileSaveSequencer.TransactionError.timedOut))
                }
            }
            try check()
            io.loadAll { managers, error in
                DispatchQueue.main.async {
                    guard self.stage == .waiting else { return }
                    self.stage = .inspecting
                    let result: Result<Void, Error>
                    do {
                        try self.check()
                        if let error { throw error }
                        guard let managers else { throw AgentConfigurationError.nativeProfileMismatch }
                        let selected = NativeVPNManagerInventory.select(from: managers) {
                            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AgentConstants.tunnelBundleID
                        }
                        guard case .one(let manager) = selected, self.io.status(manager) == .disconnected else {
                            throw AgentConfigurationError.nativeProfileMismatch
                        }
                        guard let inspect = self.inspection else { throw AgentConfigurationError.preferenceRecoveryRequired }
                        try self.inspectInventory(manager, inspect: inspect)
                        try self.check()
                        result = .success(())
                    } catch { result = .failure(error) }
                    self.finish(result)
                }
            }
        } catch { finish(.failure(error)) }
    }

    func cancel() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { self.cancel() }
            return
        }
        cancelled = true
        // If a synchronous inspection reenters cancel, defer completion until
        // its lease has actually been released and post-check has failed.
        if stage == .waiting { finish(.failure(CancellationError())) }
    }

    private func check() throws {
        guard Thread.isMainThread, stage == .acquiring || stage == .waiting || stage == .inspecting else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        guard !cancelled else { throw CancellationError() }
        guard let deadline, now() < deadline else { throw ProfileSaveSequencer.TransactionError.timedOut }
    }

    private func inspectInventory(_ manager: NETunnelProviderManager, inspect: @escaping (Observation) throws -> Void) throws {
        guard let session else { throw AgentConfigurationError.preferenceRecoveryRequired }
        try session.inspect({
            try self.check()
            guard self.io.status(manager) == .disconnected else { throw AgentConfigurationError.nativeProfileMismatch }
            let native = manager.protocolConfiguration as? NETunnelProviderProtocol
            return .init(providerBundleIdentifier: native?.providerBundleIdentifier, serverAddress: native?.serverAddress,
                metadata: native?.providerConfiguration, isEnabled: manager.isEnabled,
                isOnDemandEnabled: manager.isOnDemandEnabled, onDemandRuleCount: manager.onDemandRules?.count ?? 0,
                onDemandUsesConnectRule: manager.onDemandRules?.first is NEOnDemandRuleConnect)
        }, { observation in
            try self.check()
            try inspect(observation)
            try self.check()
        })
    }

    private func finish(_ result: Result<Void, Error>) {
        guard stage != .done else { return }
        stage = .done
        session = nil
        inspection = nil
        let callback = completion
        completion = nil
        callback?(result)
    }
}
