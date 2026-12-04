import Foundation
import NetworkExtension

/// One-shot continuation of the native-only enrollment transaction.
/// The trusted upstream owner supplies live authorization independently.
/// No native write, credential retirement, durable commit or VPN activation.
final class EnrollmentPublicCallbackOwner {
    private enum Stage { case idle, before, publishing, after, finishing, done }
    private var stage: Stage = .idle
    private var session: EnrollmentPublicCommitSession?
    private var deadline: ContinuousClock.Instant?
    private var completion: ((Result<Void, Error>) -> Void)?
    private let io: NativeVPNOperations
    private let now: () -> ContinuousClock.Instant

    init(io: NativeVPNOperations = NativeVPNOperations(),
         now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) {
        self.io = io
        self.now = now
    }

    func run(expected: MacEnrollmentAddressReceipt.Expected, generation: UUID,
             baselineDigest: String, dispatchID: UUID, commitID: UUID,
             verifyOwner: @escaping () throws -> Void,
             completed: @escaping (Result<Void, Error>) -> Void) {
        run(makeSession: {
            try SharedKeychain.makeEnrollmentPublicCommitSession(expected: expected, generation: generation,
                baselineDigest: baselineDigest, dispatchID: dispatchID, commitID: commitID, verifyOwner: { [weak self] in
                    guard let self else { throw AgentConfigurationError.preferenceRecoveryRequired }
                    try self.requireWithinDeadline()
                    try verifyOwner()
                    try self.requireWithinDeadline()
                })
        }, completed: completed)
    }

    /// Injected deterministic seam. All state is main-queue confined.
    func run(makeSession: () throws -> EnrollmentPublicCommitSession,
             completed: @escaping (Result<Void, Error>) -> Void) {
        guard Thread.isMainThread else {
            completed(.failure(AgentConfigurationError.preferenceRecoveryRequired)); return
        }
        guard stage == .idle else {
            completed(.failure(ProfileSaveSequencer.TransactionError.busy)); return
        }
        stage = .before
        completion = completed
        deadline = now().advanced(by: .seconds(30))
        do {
            session = try makeSession()
            try requireWithinDeadline()
            io.schedule(30) { [weak self] in
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.stage != .done else { return }
                    self.finish(.failure(ProfileSaveSequencer.TransactionError.timedOut))
                }
            }
            requestInventory(.before)
        } catch { finish(.failure(error)) }
    }

    private func requireWithinDeadline() throws {
        guard stage != .done, let deadline, now() < deadline else {
            throw ProfileSaveSequencer.TransactionError.timedOut
        }
    }

    private func requestInventory(_ requested: Stage) {
        do { try requireWithinDeadline() }
        catch { finish(.failure(error)); return }
        io.loadAll { managers, error in
            DispatchQueue.main.async {
                // Late or duplicate read-only callbacks cannot mutate anything.
                guard self.stage == requested else { return }
                self.stage = requested == .before ? .publishing : .finishing
                do {
                    try self.requireWithinDeadline()
                    if let error { throw error }
                    let manager = try self.select(managers)
                    guard let session = self.session else {
                        throw AgentConfigurationError.preferenceRecoveryRequired
                    }
                    // Read from this independently loaded inventory; never
                    // treat an earlier manager or optimistic fields as reload.
                    let read = { () throws -> NativePreferenceCommitSnapshot? in
                        try self.requireWithinDeadline()
                        guard self.io.status(manager) == .disconnected else {
                            throw AgentConfigurationError.nativeProfileMismatch
                        }
                        return self.snapshot(manager)
                    }
                    if requested == .before {
                        try session.commit(read)
                        try self.requireWithinDeadline()
                        self.stage = .after
                        self.requestInventory(.after)
                    } else {
                        try session.finish(read)
                        try self.requireWithinDeadline()
                        self.finish(.success(()))
                    }
                } catch { self.finish(.failure(error)) }
            }
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        guard stage != .done else { return }
        stage = .done
        // Only read-only OS requests can be outstanding here. Invalidate
        // their stage before releasing custody; no late reply can publish.
        session = nil
        let callback = completion
        completion = nil
        callback?(result)
    }

    private func select(_ managers: [NETunnelProviderManager]?) throws -> NETunnelProviderManager {
        guard let managers else { throw AgentConfigurationError.nativeProfileMismatch }
        let selected = NativeVPNManagerInventory.select(from: managers) {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AgentConstants.tunnelBundleID
        }
        guard case .one(let manager) = selected, io.status(manager) == .disconnected else {
            throw AgentConfigurationError.nativeProfileMismatch
        }
        return manager
    }

    private func snapshot(_ manager: NETunnelProviderManager) -> NativePreferenceCommitSnapshot {
        let native = manager.protocolConfiguration as? NETunnelProviderProtocol
        return .init(providerBundleIdentifier: native?.providerBundleIdentifier, serverAddress: native?.serverAddress,
            metadata: native?.providerConfiguration, isEnabled: manager.isEnabled,
            isOnDemandEnabled: manager.isOnDemandEnabled, onDemandRuleCount: manager.onDemandRules?.count ?? 0,
            onDemandUsesConnectRule: manager.onDemandRules?.first is NEOnDemandRuleConnect)
    }
}
