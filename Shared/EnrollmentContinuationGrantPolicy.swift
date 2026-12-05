import Foundation
import CryptoKit

/// Cryptographic payload for SACG, separate from the legacy SAPF grant.
/// A trusted transport must establish the mutually authenticated exporter
/// independently and retain the actual Rust lease. No live caller, claim,
/// activation, socket construction or terminal settlement in this type.
enum EnrollmentContinuationGrantPolicy {
    enum Failure: Error, Equatable {
        case invalidContext, invalidGrant, invalidSignature, invalidChannel, pinChanged, spent, expired
    }

    struct Context: Equatable, Sendable {
        let expected: MacEnrollmentAddressReceipt.Expected
        let generation: UUID
        let clientNonce: Data

        func requestFrame() throws -> Data {
            guard expected.revision > 0, (2...254).contains(Int(expected.slot)),
                  expected.transactionID.uuidString != "00000000-0000-0000-0000-000000000000",
                  let frame = MacPeerOwnerRequestFrame.encodeContinuation(requestID: expected.requestID,
                    daemonGeneration: generation, rosterEpoch: expected.rosterEpoch,
                    expectedRevision: expected.revision - 1, serverPublicKey: expected.serverPublicKey,
                    clientPublicKey: expected.clientPublicKey, nonce: clientNonce)
            else { throw Failure.invalidContext }
            return frame
        }
    }

    private struct Grant: Codable {
        let version: Int
        let requestDigest: Data
        let receiptDigest: Data
        let leaseID: UUID
        let serverChallenge: Data
        let lifetimeMilliseconds: UInt32
    }

    private struct Wire: Codable {
        let version: Int
        let grant: Data
        let signature: Data
        let receipt: Data
        let receiptSignature: Data
        let channelProof: Data
    }

    struct VerifiedGrant {
        let leaseID: UUID
        let serverChallenge: Data
        let deadline: ContinuousClock.Instant
        let receipt: VerifiedEnrollmentReceiptPolicy.Verified
        let transcriptDigest: Data
        fileprivate init(leaseID: UUID, serverChallenge: Data, deadline: ContinuousClock.Instant,
            receipt: VerifiedEnrollmentReceiptPolicy.Verified, transcriptDigest: Data) {
            self.leaseID = leaseID; self.serverChallenge = serverChallenge; self.deadline = deadline
            self.receipt = receipt; self.transcriptDigest = transcriptDigest
        }
    }

    private static func encode<T: Encodable>(_ value: T, limit: Int) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(value)
        guard (1...limit).contains(bytes.count) else { throw Failure.invalidGrant }
        return bytes
    }

    private static func digest(_ bytes: Data) -> Data { Data(SHA256.hash(data: bytes)) }

    private static func signingMessage(_ grant: Data) -> Data {
        Data("security-agent/enrollment-continuation/grant/v1\u{0}".utf8) + grant
    }

    private static func channelKey(_ exporter: SymmetricKey, context: Context) throws -> SymmetricKey {
        guard exporter.bitCount == 256, exporter.withUnsafeBytes({ $0.contains(where: { $0 != 0 }) }) else {
            throw Failure.invalidChannel
        }
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: exporter, salt: context.clientNonce,
            info: Data("security-agent/enrollment-continuation/channel/v1\u{0}".utf8) +
                digest(try context.requestFrame()), outputByteCount: 32)
    }

    private static func proofMessage(grant: Data, signature: Data, receiptSignature: Data) -> Data {
        // Signatures are fixed width; grant is last, exact canonical bytes.
        Data("security-agent/enrollment-continuation/server-proof/v1\u{0}".utf8) +
            signature + receiptSignature + grant
    }

    private static func validGrant(_ grant: Grant, context: Context, receipt: Data) throws -> Bool {
        let requestDigest = digest(try context.requestFrame())
        return grant.version == 1 && grant.leaseID.uuidString != "00000000-0000-0000-0000-000000000000" &&
            grant.serverChallenge.count == 32 && grant.serverChallenge.contains(where: { $0 != 0 }) &&
            grant.serverChallenge != context.clientNonce && (1...30_000).contains(grant.lifetimeMilliseconds) &&
            grant.requestDigest == requestDigest && grant.receiptDigest == digest(receipt)
    }

    /// Mac issuer primitive. Caller supplies actual approved context and
    /// fresh unpredictable lease/challenge, remaining owner lifetime (not a
    /// new 30 seconds), independently pinned signer, and exact durable receipt.
    /// The trusted owner must fence all writes and retain custody after return.
    static func issue(context: Context, leaseID: UUID, serverChallenge: Data,
        lifetimeMilliseconds: UInt32, receiptBytes: Data, receiptSignature: Data,
        signingKey: Curve25519.Signing.PrivateKey, independentlyPinnedSigner: Data,
        authenticatedExporter: SymmetricKey, verifyOwner: () throws -> Void) throws -> Data {
        try verifyOwner()
        guard signingKey.publicKey.rawRepresentation == independentlyPinnedSigner else { throw Failure.pinChanged }
        _ = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: receiptBytes, signature: receiptSignature,
            trust: .init(signingPublicKey: independentlyPinnedSigner, expected: context.expected))
        let grant = Grant(version: 1, requestDigest: digest(try context.requestFrame()),
            receiptDigest: digest(receiptBytes), leaseID: leaseID, serverChallenge: serverChallenge,
            lifetimeMilliseconds: lifetimeMilliseconds)
        guard try validGrant(grant, context: context, receipt: receiptBytes) else { throw Failure.invalidGrant }
        let bytes = try encode(grant, limit: 2048)
        let signature = try signingKey.signature(for: signingMessage(bytes))
        let key = try channelKey(authenticatedExporter, context: context)
        let proof = Data(HMAC<SHA256>.authenticationCode(for: proofMessage(grant: bytes,
            signature: signature, receiptSignature: receiptSignature), using: key))
        let wire = try encode(Wire(version: 1, grant: bytes, signature: signature, receipt: receiptBytes,
            receiptSignature: receiptSignature, channelProof: proof), limit: 8192)
        try verifyOwner()
        return wire
    }

    /// One-shot client verifier. Context and nonce are fixed before sending
    /// SAPC; deadline starts before the request. Server lifetime may shorten,
    /// never extend, the locally fixed deadline. This is NOT remote liveness.
    actor ClientSession {
        let context: Context
        private let pin: Data
        private let key: SymmetricKey
        private let started: ContinuousClock.Instant
        private let deadline: ContinuousClock.Instant
        private let now: @Sendable () -> ContinuousClock.Instant
        private var spent = false

        init(expected: MacEnrollmentAddressReceipt.Expected, generation: UUID,
            independentlyPinnedSigner: Data, authenticatedExporter: SymmetricKey,
            now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock().now }) throws {
            var rng = SystemRandomNumberGenerator()
            let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
            let context = Context(expected: expected, generation: generation, clientNonce: nonce)
            _ = try context.requestFrame()
            guard independentlyPinnedSigner.count == 32,
                  independentlyPinnedSigner.contains(where: { $0 != 0 }),
                  independentlyPinnedSigner != Data(base64Encoded: expected.serverPublicKey),
                  independentlyPinnedSigner != Data(base64Encoded: expected.clientPublicKey),
                  (try? Curve25519.Signing.PublicKey(rawRepresentation: independentlyPinnedSigner)) != nil
                else { throw Failure.invalidContext }
            self.context = context
            pin = independentlyPinnedSigner
            key = try channelKey(authenticatedExporter, context: context)
            self.now = now
            let start = now()
            started = start
            deadline = start.advanced(by: .seconds(30))
        }

        func abandon() { spent = true }

        func verify(_ bytes: Data, readPersistedPin: () throws -> Data) throws -> VerifiedGrant {
            guard !spent else { throw Failure.spent }
            spent = true
            try check(deadline)
            guard try readPersistedPin() == pin else { throw Failure.pinChanged }
            guard (1...8192).contains(bytes.count),
                  let wire = try? JSONDecoder().decode(Wire.self, from: bytes), wire.version == 1,
                  try encode(wire, limit: 8192) == bytes,
                  (1...2048).contains(wire.grant.count), wire.signature.count == 64,
                  wire.receiptSignature.count == 64, wire.channelProof.count == 32,
                  let grant = try? JSONDecoder().decode(Grant.self, from: wire.grant),
                  try encode(grant, limit: 2048) == wire.grant,
                  try validGrant(grant, context: context, receipt: wire.receipt)
                else { throw Failure.invalidGrant }
            let signer = try Curve25519.Signing.PublicKey(rawRepresentation: pin)
            guard signer.isValidSignature(wire.signature, for: signingMessage(wire.grant)) else {
                throw Failure.invalidSignature
            }
            guard HMAC<SHA256>.isValidAuthenticationCode(wire.channelProof,
                authenticating: proofMessage(grant: wire.grant, signature: wire.signature,
                    receiptSignature: wire.receiptSignature), using: key) else { throw Failure.invalidChannel }
            let receipt = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: wire.receipt,
                signature: wire.receiptSignature, trust: .init(signingPublicKey: pin, expected: context.expected))
            let effective = min(deadline, started.advanced(by: .milliseconds(Int64(grant.lifetimeMilliseconds))))
            guard try readPersistedPin() == pin else { throw Failure.pinChanged }
            try check(effective)
            return VerifiedGrant(leaseID: grant.leaseID, serverChallenge: grant.serverChallenge,
                deadline: effective, receipt: receipt, transcriptDigest: digest(bytes))
        }

        private func check(_ limit: ContinuousClock.Instant) throws {
            guard now() < limit, !Task.isCancelled else { throw Failure.expired }
        }
    }
}
