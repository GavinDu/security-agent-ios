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

/// Public wire framing only. Both signatures and local challenge must
/// still be verified by the single-use session. No pin or secret on wire.
struct EnrollmentFreshnessResponseWire: Equatable, Sendable {
    let grantBytes: Data
    let grantSignature: Data
    let receiptBytes: Data
    let receiptSignature: Data

    static let maxBytes = 8192
    private struct Record: Codable {
        let version: Int
        let grantBytes: Data
        let grantSignature: Data
        let receiptBytes: Data
        let receiptSignature: Data
    }

    func canonicalBytes() -> Data? {
        guard (1...EnrollmentFreshnessGrant.maxBytes).contains(grantBytes.count),
              (1...MacEnrollmentAddressReceipt.maxBytes).contains(receiptBytes.count),
              grantSignature.count == 64, receiptSignature.count == 64 else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let bytes = try? encoder.encode(Record(version: 1, grantBytes: grantBytes,
                  grantSignature: grantSignature, receiptBytes: receiptBytes, receiptSignature: receiptSignature)),
              (1...Self.maxBytes).contains(bytes.count) else { return nil }
        return bytes
    }

    fileprivate static func parse(_ bytes: Data) -> Self? {
        guard (1...maxBytes).contains(bytes.count),
              let record = try? JSONDecoder().decode(Record.self, from: bytes),
              record.version == 1 else { return nil }
        let response = Self(grantBytes: record.grantBytes, grantSignature: record.grantSignature,
            receiptBytes: record.receiptBytes, receiptSignature: record.receiptSignature)
        return response.canonicalBytes() == bytes ? response : nil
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
    private var abandoned = false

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

    /// Permanently invalidate the attempt when the trusted owner abandons
    /// its intent (including while an injected transport is suspended).
    /// The owner must also cancel/close the real transport. This cannot
    /// retract evidence already returned before abandonment.
    func abandon() {
        abandoned = true
        spent = true
    }

    /// Consume the session on ANY attempt, including malformed/expired
    /// responses. No suspension during verification or retry permission.
    /// A successful result is still only verification, not durable claim
    /// or VPN activation. Pin callback is trusted local storage, not wire data.
    func verify(grantBytes: Data, grantSignature: Data, receiptBytes: Data, receiptSignature: Data,
                readPersistedPin: () throws -> Data) throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try consume()
        return try verifyConsumed(grantBytes: grantBytes, grantSignature: grantSignature,
            receiptBytes: receiptBytes, receiptSignature: receiptSignature, readPersistedPin: readPersistedPin)
    }

    /// Consume before even parsing untrusted framing; malformed wire cannot
    /// leave a challenge reusable. No independent parse/verify bypass here.
    func verifyWire(_ bytes: Data, readPersistedPin: () throws -> Data)
        throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try consume()
        guard let wire = EnrollmentFreshnessResponseWire.parse(bytes) else { throw Failure.wrongGrant }
        return try verifyConsumed(grantBytes: wire.grantBytes, grantSignature: wire.grantSignature,
            receiptBytes: wire.receiptBytes, receiptSignature: wire.receiptSignature,
            readPersistedPin: readPersistedPin)
    }

    /// Local owner reply framing (4-byte big-endian length + exact payload).
    /// Transport must enforce the bound before allocation, collect complete
    /// bytes and require EOF under one deadline; this parser is not I/O.
    /// Invalid prefix/length consumes the attempt just like malformed JSON.
    func verifyLocalReply(_ frame: Data, readPersistedPin: () throws -> Data)
        throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try consume()
        guard (5...(EnrollmentFreshnessResponseWire.maxBytes + 4)).contains(frame.count)
              else { throw Failure.wrongGrant }
        let count = frame.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard count > 0, count <= UInt32(EnrollmentFreshnessResponseWire.maxBytes),
              Int(count) == frame.count - 4,
              let wire = EnrollmentFreshnessResponseWire.parse(Data(frame.dropFirst(4)))
              else { throw Failure.wrongGrant }
        return try verifyConsumed(grantBytes: wire.grantBytes, grantSignature: wire.grantSignature,
            receiptBytes: wire.receiptBytes, receiptSignature: wire.receiptSignature,
            readPersistedPin: readPersistedPin)
    }

    /// Future independently authenticated transport owner only. Consumes
    /// before sending or reading, including transport failure. The owner
    /// must enforce the supplied absolute deadline and cancel its I/O.
    /// nil is actual EOF, never a temporary absence of bytes. No retry,
    /// remote endpoint discovery, or authorization is created here.
    func verifyStream(
        send: @Sendable (Challenge, ContinuousClock.Instant) async throws -> Void,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?,
        readPersistedPin: () throws -> Data
    ) async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try consume()
        try await send(challenge, deadline)
        try checkStreamTime()
        var prefix = Data()
        while prefix.count < 4 {
            prefix.append(try await readExactChunk(maximum: 4 - prefix.count, read: read))
        }
        let count = prefix.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard count > 0, count <= UInt32(EnrollmentFreshnessResponseWire.maxBytes)
            else { throw Failure.wrongGrant }
        var payload = Data()
        while payload.count < Int(count) {
            payload.append(try await readExactChunk(maximum: Int(count) - payload.count, read: read))
        }
        // A valid prefix and payload alone are insufficient: reject any
        // trailing byte, empty non-EOF read or transport failure.
        try checkStreamTime()
        let trailing = try await read(1, deadline)
        try checkStreamTime()
        guard trailing == nil,
              let wire = EnrollmentFreshnessResponseWire.parse(payload)
              else { throw Failure.wrongGrant }
        return try verifyConsumed(grantBytes: wire.grantBytes, grantSignature: wire.grantSignature,
            receiptBytes: wire.receiptBytes, receiptSignature: wire.receiptSignature,
            readPersistedPin: readPersistedPin)
    }

    /// Bind a single-use stream to independently authorized owner context.
    /// SAPF is public framing, not client authentication. The transport
    /// owner must already have authenticated the channel and authorization.
    /// No arbitrary generation, slot, revision or transaction from the
    /// reply can replace the expected committed enrollment.
    func verifyAuthorizedStream(expected: MacEnrollmentAddressReceipt.Expected,
        daemonGeneration: UUID,
        send: @Sendable (Data, ContinuousClock.Instant) async throws -> Void,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?,
        readPersistedPin: () throws -> Data
    ) async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        let verified = try await verifyStream(send: { challenge, deadline in
            guard expected.requestID == challenge.requestID,
                  expected.serverPublicKey == challenge.serverPublicKey,
                  expected.clientPublicKey == challenge.clientPublicKey,
                  EnrollmentFreshnessGrant.nonzero(expected.transactionID),
                  expected.revision > 0, (2...254).contains(Int(expected.slot)),
                  let frame = MacPeerOwnerRequestFrame.encodeFreshness(
                    requestID: expected.requestID, daemonGeneration: daemonGeneration,
                    rosterEpoch: expected.rosterEpoch, expectedRevision: expected.revision - 1,
                    serverPublicKey: expected.serverPublicKey, clientPublicKey: expected.clientPublicKey,
                    nonce: challenge.nonce)
                  else { throw Failure.invalidIntent }
            try await send(frame, deadline)
        }, read: read, readPersistedPin: readPersistedPin)
        // Actor reentrancy may allow abandonment at the inner async return.
        try checkStreamTime()
        guard verified.matches(expected) else { throw Failure.wrongGrant }
        return verified
    }

    /// No suspension between the final freshness/abandonment check and the
    /// synchronous durable claim callback. If expiry/cancellation occurs
    /// during the insert, the caller must recover historical evidence;
    /// never infer success or retry a consumed claim.
    func verifyAuthorizedAndClaim(expected: MacEnrollmentAddressReceipt.Expected,
        daemonGeneration: UUID,
        send: @Sendable (Data, ContinuousClock.Instant) async throws -> Void,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?,
        readPersistedPin: () throws -> Data,
        claim: (VerifiedEnrollmentReceiptPolicy.Verified) throws -> VerifiedEnrollmentReceiptPolicy.Claim
    ) async throws -> VerifiedEnrollmentReceiptPolicy.Claim {
        let verified = try await verifyAuthorizedStream(expected: expected, daemonGeneration: daemonGeneration,
            send: send, read: read, readPersistedPin: readPersistedPin)
        try checkStreamTime()
        let result = try claim(verified)
        try checkStreamTime()
        return result
    }

    private func checkStreamTime() throws {
        guard !abandoned else { throw Failure.spent }
        guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
    }

    private func readExactChunk(maximum: Int,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?) async throws -> Data {
        try checkStreamTime()
        let chunk = try await read(maximum, deadline)
        try checkStreamTime()
        guard let chunk, !chunk.isEmpty, chunk.count <= maximum else { throw Failure.wrongGrant }
        return chunk
    }

    private func consume() throws {
        guard !spent else { throw Failure.spent }
        spent = true
        guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
    }

    private func verifyConsumed(grantBytes: Data, grantSignature: Data,
        receiptBytes: Data, receiptSignature: Data, readPersistedPin: () throws -> Data)
        throws -> VerifiedEnrollmentReceiptPolicy.Verified {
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
