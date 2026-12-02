import Foundation
import CryptoKit

/// Trusted Mac owner protocol slice. The caller MUST retain the actual
/// authenticated peer/roster mutation fence across the entire attempt,
/// including each suspension, and provide a verified fresh exporter.
/// Local staging and acknowledgment are not daemon PSK installation,
/// bilateral commit or activation. No live network/UI caller.
actor MacPSKIssuerSession {
    enum Failure: Error, Equatable { case spent, changedStage, invalidReceipt, expired }
    private enum Phase { case initial, preparing, awaiting, terminal }
    private let now: @Sendable () -> ContinuousClock.Instant
    private let deadline: ContinuousClock.Instant
    private let context: PeerPSKConfidentialEnvelope.Context
    private let envelope: PeerPSKConfidentialEnvelope
    private let verifyOwner: @Sendable () throws -> Void
    private let readStage: @Sendable () throws -> Data?
    private let insertIfAbsent: @Sendable (Data) throws -> Void
    private var phase = Phase.initial
    private var frozenStage: Data?

    init(context: PeerPSKConfidentialEnvelope.Context, authenticatedExporter: SymmetricKey,
         verifyOwner: @escaping @Sendable () throws -> Void,
         readStage: @escaping @Sendable () throws -> Data?,
         insertIfAbsent: @escaping @Sendable (Data) throws -> Void,
         now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock().now }) throws {
        self.now = now
        self.deadline = now().advanced(by: .seconds(30))
        self.context = context
        self.envelope = try PeerPSKConfidentialEnvelope(role: .issuer, context: context,
            authenticatedExporter: authenticatedExporter, now: now)
        self.verifyOwner = verifyOwner
        self.readStage = readStage
        self.insertIfAbsent = insertIfAbsent
    }

    private func checkOwner() throws {
        try Task.checkCancellation()
        guard now() < deadline else { throw Failure.expired }
        try verifyOwner()
        try Task.checkCancellation()
        guard now() < deadline else { throw Failure.expired }
    }

    private func checkStage(_ expected: Data) throws {
        try checkOwner()
        guard try readStage() == expected else { throw Failure.changedStage }
        try checkOwner()
    }

    /// Generate secret locally only after the trusted owner is verified.
    /// Insert and verify the exact durable stage BEFORE producing any wire.
    /// A failed/ambiguous insert is never a second fresh attempt.
    func prepare() async throws -> Data {
        guard phase == .initial else { throw Failure.spent }
        phase = .preparing
        var success = false
        defer { if !success { phase = .terminal; frozenStage = nil } }
        try checkOwner()
        guard try readStage() == nil else { throw PeerPSKBindingPolicy.StageError.alreadyStaged }
        try checkOwner()
        let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let receipt = try PeerPSKBindingPolicy.stageInitial(serverPublicKey: context.serverPublicKey,
            requirement: context.requirement, secret: secret, mode: .freshEnvelope,
            verifyLocalState: { try checkOwner() }, readStage: readStage, insertIfAbsent: insertIfAbsent)
        guard receipt.serverPublicKey == context.serverPublicKey, receipt.requirement == context.requirement
            else { throw Failure.invalidReceipt }
        guard let exact = try readStage() else { throw Failure.changedStage }
        _ = try PeerPSKBindingPolicy.recoverInitial(serverPublicKey: context.serverPublicKey,
            requirement: context.requirement, expectedSecret: secret,
            verifyLocalState: { try checkOwner() }, readStage: {
                guard try readStage() == exact else { throw Failure.changedStage }
                return exact
            })
        let wire = try await envelope.seal(secret)
        try checkStage(exact)
        frozenStage = exact
        phase = .awaiting
        success = true
        return wire
    }

    /// Consume even on failure, recheck the local stage and current owner
    /// before and after proof verification. Return public receipt only;
    /// no commit authority. A new owner must recover pending state separately.
    func confirm(_ code: Data) async throws -> PeerPSKBindingPolicy.StageReceipt {
        guard phase == .awaiting, let exact = frozenStage else { throw Failure.spent }
        phase = .terminal
        frozenStage = nil
        try checkStage(exact)
        let receipt = try await envelope.verifyStagedAcknowledgment(code)
        try checkStage(exact)
        guard receipt.serverPublicKey == context.serverPublicKey, receipt.requirement == context.requirement
            else { throw Failure.invalidReceipt }
        return receipt
    }
}
