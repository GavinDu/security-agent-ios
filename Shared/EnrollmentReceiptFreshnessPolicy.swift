import CryptoKit
import Foundation

/// Separate signed freshness authorization, never inferred from the receipt.
/// A future trusted Mac owner may issue this only under its current verified
/// exclusive lease. No server signing endpoint or live transport is provided.
struct EnrollmentFreshnessGrant: Codable, Equatable {
    let version: Int
    let nonce: Data
    let requestID: UUID
    let transactionID: UUID
    let serverPublicKey: String
    let clientPublicKey: String
    let rosterEpoch: UUID
    let revision: UInt64
    let slot: UInt8

    static let maxBytes = 2048
    fileprivate static func nonzero(_ id: UUID) -> Bool {
        id.uuidString != "00000000-0000-0000-0000-000000000000"
    }

    func canonicalBytes() -> Data? {
        guard version == 1, nonce.count == 32, nonce.contains(where: { $0 != 0 }),
              Self.nonzero(requestID), Self.nonzero(transactionID), Self.nonzero(rosterEpoch),
              CanonicalWireGuardPublicKeyPolicy.accepts(serverPublicKey),
              CanonicalWireGuardPublicKeyPolicy.accepts(clientPublicKey),
              serverPublicKey != clientPublicKey, revision > 0, (2...254).contains(Int(slot))
              else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let bytes = try? encoder.encode(self), (1...Self.maxBytes).contains(bytes.count) else { return nil }
        return bytes
    }

    fileprivate static func parse(_ bytes: Data) -> Self? {
        guard (1...maxBytes).contains(bytes.count),
              let value = try? JSONDecoder().decode(Self.self, from: bytes),
              value.canonicalBytes() == bytes else { return nil }
        return value
    }

    static func signingMessage(_ canonical: Data) -> Data {
        Data("security-agent.enrollment-freshness-grant.v1\u{0}".utf8) + canonical
    }

    fileprivate var expected: MacEnrollmentAddressReceipt.Expected {
        .init(requestID: requestID, transactionID: transactionID, serverPublicKey: serverPublicKey,
              clientPublicKey: clientPublicKey, rosterEpoch: rosterEpoch, revision: revision, slot: slot)
    }
}

/// One in-memory attempt, local monotonic 30-second deadline; never persisted
/// or resumed. Independent pin must be read from the trusted local store,
/// and the request must already belong to an authenticated enrollment intent.
/// This gate does not prove real Mac authorization or ongoing peer liveness.
actor EnrollmentReceiptFreshnessSession {
    enum Failure: Error, Equatable {
        case invalidIntent, spent, expired, wrongGrant, invalidSignature, pinChanged
    }

    struct Challenge: Equatable, Sendable {
        let nonce: Data
        let requestID: UUID
        let serverPublicKey: String
        let clientPublicKey: String
    }

    let challenge: Challenge
    private let signer: Data
    private let deadline: ContinuousClock.Instant
    private let now: () -> ContinuousClock.Instant
    private var spent = false

    init(requestID: UUID, serverPublicKey: String, clientPublicKey: String,
         independentlyPinnedSigner: Data,
         now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) throws {
        guard EnrollmentFreshnessGrant.nonzero(requestID),
              CanonicalWireGuardPublicKeyPolicy.accepts(serverPublicKey),
              CanonicalWireGuardPublicKeyPolicy.accepts(clientPublicKey),
              serverPublicKey != clientPublicKey,
              independentlyPinnedSigner.count == 32,
              independentlyPinnedSigner.contains(where: { $0 != 0 }),
              independentlyPinnedSigner != Data(base64Encoded: serverPublicKey),
              independentlyPinnedSigner != Data(base64Encoded: clientPublicKey),
              (try? Curve25519.Signing.PublicKey(rawRepresentation: independentlyPinnedSigner)) != nil
              else { throw Failure.invalidIntent }
        var random = SystemRandomNumberGenerator()
        let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &random) })
        guard nonce.contains(where: { $0 != 0 }) else { throw Failure.invalidIntent }
        challenge = Challenge(nonce: nonce, requestID: requestID,
                              serverPublicKey: serverPublicKey, clientPublicKey: clientPublicKey)
        signer = independentlyPinnedSigner
        self.now = now
        deadline = now().advanced(by: .seconds(30))
    }

    /// Consume the session on ANY attempt, including malformed/expired
    /// responses. No suspension during verification or retry permission.
    /// A successful result is still only verification, not durable claim
    /// or VPN activation. Pin callback is trusted local storage, not wire data.
    func verify(grantBytes: Data, grantSignature: Data, receiptBytes: Data, receiptSignature: Data,
                readPersistedPin: () throws -> Data) throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        guard !spent else { throw Failure.spent }
        spent = true
        guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
        guard let grant = EnrollmentFreshnessGrant.parse(grantBytes),
              grant.nonce == challenge.nonce, grant.requestID == challenge.requestID,
              grant.serverPublicKey == challenge.serverPublicKey,
              grant.clientPublicKey == challenge.clientPublicKey else { throw Failure.wrongGrant }
        guard try readPersistedPin() == signer else { throw Failure.pinChanged }
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: signer)
        guard grantSignature.count == 64,
              key.isValidSignature(grantSignature, for: EnrollmentFreshnessGrant.signingMessage(grantBytes))
              else { throw Failure.invalidSignature }
        let verified = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: receiptBytes,
            signature: receiptSignature, trust: .init(signingPublicKey: signer, expected: grant.expected))
        guard try readPersistedPin() == signer else { throw Failure.pinChanged }
        guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
        return verified
    }
}
