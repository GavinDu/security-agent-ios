import Foundation
import CryptoKit

/// Trusted Mac owner protocol slice. The caller MUST retain the actual
/// authenticated peer/roster mutation fence across the entire attempt,
/// including each suspension, and provide a verified fresh exporter.
/// Local staging and acknowledgment are not daemon PSK installation,
/// bilateral commit or activation. No live network/UI caller.
actor MacPSKIssuerSession {
    enum Failure: Error, Equatable { case spent, changedStage, invalidReceipt, expired, invalidInstallation }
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
        try await confirmStage(code).0
    }

    private func confirmStage(_ code: Data) async throws -> (PeerPSKBindingPolicy.StageReceipt, Data) {
        guard phase == .awaiting, let exact = frozenStage else { throw Failure.spent }
        phase = .terminal
        frozenStage = nil
        try checkStage(exact)
        let receipt = try await envelope.verifyStagedAcknowledgment(code)
        try checkStage(exact)
        guard receipt.serverPublicKey == context.serverPublicKey, receipt.requirement == context.requirement
            else { throw Failure.invalidReceipt }
        return (receipt, exact)
    }

    /// One-shot issuance only after a valid client-stage acknowledgment.
    /// The independent authenticated daemon owner must supply the installed
    /// peer's proof via a fenced read-only operation, not synthesize it from
    /// the local stage. No installation, secret export or activation here.
    struct InstallationAssertion: Sendable {
        let bytes: Data
        let proof: Data
        let signature: Data
    }

    func confirmAndAttestInstallation(_ code: Data,
        expected: PeerPSKInstallationEvidencePolicy.Expected,
        readInstalledProof: @Sendable (PeerPSKInstallationEvidencePolicy.Expected) throws -> Data,
        signingKey: Curve25519.Signing.PrivateKey) async throws -> InstallationAssertion {
        // Consume acknowledgment before any externally supplied operation,
        // including an invalid independent installation context.
        let (receipt, exact) = try await confirmStage(code)
        guard expected.isValid, expected.serverPublicKey == receipt.serverPublicKey,
              expected.requirement == receipt.requirement,
              expected.challenge != context.challenge,
              signingKey.publicKey.rawRepresentation != Data(base64Encoded: expected.serverPublicKey),
              signingKey.publicKey.rawRepresentation != Data(base64Encoded: expected.requirement.clientPublicKey)
            else { throw Failure.invalidInstallation }
        guard let secret = try PeerPSKBindingPolicy.select(serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.requirement.clientPublicKey, legacyPresent: false,
            boundRecord: exact, requirement: expected.requirement) else { throw Failure.invalidInstallation }
        let assertion = PeerPSKInstallationEvidencePolicy.Assertion(expected: expected)
        let bytes = try PeerPSKInstallationEvidencePolicy.canonicalAssertion(assertion)
        func observe() throws -> Data {
            try checkStage(exact)
            let proof = try readInstalledProof(expected)
            try checkStage(exact)
            guard try PeerPSKInstallationEvidencePolicy.acceptsProof(proof, assertion: assertion, secret: secret)
                else { throw Failure.invalidInstallation }
            return proof
        }
        let proof = try observe()
        let signature = try signingKey.signature(for:
            PeerPSKInstallationEvidencePolicy.signingMessage(assertionBytes: bytes, proof: proof))
        guard try observe() == proof else { throw Failure.invalidInstallation }
        try checkStage(exact)
        return InstallationAssertion(bytes: bytes, proof: proof, signature: signature)
    }
}
