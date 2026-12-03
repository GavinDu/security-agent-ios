import Foundation
import NetworkExtension

/// One-use native-only enrollment transaction owner. Not connected to the
/// ordinary pairing UI or VPN startup. A trusted upstream owner must supply
/// current remote authorization; historical enrollment is insufficient.
/// Native IO defaults to real NetworkExtension calls.
final class EnrollmentNativeCallbackOwner {
    private let io: NativeVPNOperations
    private let sequencer: ProfileSaveSequencer
    private let now: () -> ContinuousClock.Instant
    private var deadline: ContinuousClock.Instant?
    private var session: EnrollmentNativeWriteSession?
    private var used = false
    private var candidateDigest: String?
    private var candidateManager: NETunnelProviderManager?

    init(io: NativeVPNOperations = NativeVPNOperations(), sequencer: ProfileSaveSequencer = ProfileSaveSequencer(),
         now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) {
        self.io = io
        self.sequencer = sequencer
        self.now = now
    }

    /// The main-queue timer is only notification: synchronous Keychain work
    /// or a queued callback can delay it. Never initiate a new native step
    /// after the absolute monotonic deadline even if that timer has not run.
    private func requireWithinDeadline() throws {
        guard let deadline, now() < deadline else {
            throw ProfileSaveSequencer.TransactionError.timedOut
        }
    }

    /// Only the future authenticated owner invokes this entry. No direct
    /// connection, App Group commit, route install, rollback or activation.
    func run(claim: VerifiedEnrollmentReceiptPolicy.Claim, expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID,
        verifyOwner: @escaping () throws -> Void, completed: @escaping (Result<Void, Error>) -> Void) {
        run(makeSession: {
            try SharedKeychain.makeEnrollmentNativeWriteSession(claim: claim, expected: expected,
                generation: generation, baselineDigest: baselineDigest, dispatchID: dispatchID, verifyOwner: { [weak self] in
                    guard let self else { throw AgentConfigurationError.preferenceRecoveryRequired }
                    try self.requireWithinDeadline()
                    try verifyOwner()
                    try self.requireWithinDeadline()
                })
        }, completed: completed)
    }

    /// Internal deterministic seam; production callers use the typed entry.
    /// Must be invoked on main. Retain the session across a timed-out
    /// operation until its terminal callback; never re-enter this owner.
    func run(makeSession: () throws -> EnrollmentNativeWriteSession,
             completed: @escaping (Result<Void, Error>) -> Void) {
        guard Thread.isMainThread else {
            completed(.failure(AgentConfigurationError.preferenceRecoveryRequired)); return
        }
        guard !used, !sequencer.isBusy else {
            completed(.failure(ProfileSaveSequencer.TransactionError.busy)); return
        }
        used = true
        deadline = now().advanced(by: .seconds(30))
        do {
            session = try makeSession()
            try requireWithinDeadline()
        } catch {
            session = nil
            completed(.failure(error)); return
        }

        // Session acquisition precedes fresh inventory. All native callbacks
        // marshal to main and the existing sequencer owns timeout/epoch gates.
        sequencer.run(saveNative: { reply in
            var inventoryHandled = false
            self.io.loadAll { managers, error in
                DispatchQueue.main.async {
                    guard !inventoryHandled else { return }
                    inventoryHandled = true
                    guard !self.sequencer.isAwaitingNativeCompletion else {
                        reply(ProfileSaveSequencer.TransactionError.timedOut); return
                    }
                    do {
                        try self.requireWithinDeadline()
                        if let error { throw error }
                        let manager = try self.select(managers)
                        guard let session = self.session else { throw AgentConfigurationError.preferenceRecoveryRequired }
                        let digest = try session.prepare(self.snapshot(manager))
                        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
                              self.io.status(manager) == .disconnected else {
                            throw AgentConfigurationError.nativeProfileMismatch
                        }
                        try session.verifyBeforeSubmit(self.snapshot(manager))
                        try self.requireWithinDeadline()
                        guard self.io.status(manager) == .disconnected else {
                            throw AgentConfigurationError.nativeProfileMismatch
                        }
                        // Change only the public digest/version on the unique
                        // disconnected exact baseline; no secret or new routes.
                        configuration.providerConfiguration = NativeProfileBindingPolicy.metadata(
                            for: digest, version: NativeProfileBindingPolicy.addressBoundVersion)
                        manager.protocolConfiguration = configuration
                        self.candidateDigest = digest
                        try self.requireWithinDeadline()
                        self.io.save(manager) { error in
                            // Keep the callback owner alive through late OS
                            // completion, including after client releases it.
                            withExtendedLifetime(self) { reply(error) }
                        }
                    } catch { reply(error) }
                }
            }
        }, reloadNative: { reply in
            // Fresh inventory rather than optimistic fields of the saved
            // manager. An exact candidate readback is not activation.
            do { try self.requireWithinDeadline() }
            catch { reply(error); return }
            var inventoryHandled = false
            self.io.loadAll { managers, error in
                DispatchQueue.main.async {
                    guard !inventoryHandled else { return }
                    inventoryHandled = true
                    guard !self.sequencer.isAwaitingNativeCompletion else {
                        reply(ProfileSaveSequencer.TransactionError.timedOut); return
                    }
                    do {
                        try self.requireWithinDeadline()
                        if let error { throw error }
                        let manager = try self.select(managers)
                        let native = self.snapshot(manager)
                        guard let digest = self.candidateDigest,
                              native.metadata?.count == 2,
                              native.metadata?["profileVersion"] as? Int == NativeProfileBindingPolicy.addressBoundVersion,
                              native.metadata?["publicProfileDigest"] as? String == digest else {
                            throw AgentConfigurationError.nativeProfileMismatch
                        }
                        self.candidateManager = manager
                        reply(nil)
                    } catch { reply(error) }
                }
            }
        }, commitPublicProfile: {
            // The sequencer's final callback only verifies native readback
            // and retires the generic OS-write marker. No public profile write.
            guard let session = self.session, let manager = self.candidateManager,
                  self.io.status(manager) == .disconnected else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            let native = self.snapshot(manager)
            try self.requireWithinDeadline()
            try session.finish(native)
        }, nativeSettledAfterTimeout: {
            self.session = nil
            self.candidateManager = nil
        }, completed: { result in
            if !self.sequencer.isAwaitingNativeCompletion {
                self.session = nil
                self.candidateManager = nil
            }
            completed(result)
        })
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
