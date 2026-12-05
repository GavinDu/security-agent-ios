import Foundation
import CryptoKit

/// Cryptographic payload for SACG, separate from the legacy SAPF grant.
/// A trusted transport must establish the mutually authenticated exporter
/// independently and retain the actual Rust lease. No live caller, claim,
/// activation, socket construction or terminal settlement in this type.
enum EnrollmentContinuationGrantPolicy {
    enum Failure: Error, Equatable {
        case invalidContext, invalidGrant, invalidSignature, invalidChannel, pinChanged, spent, expired
        case invalidTerminal, changedCommitment
        case invalidSettlement, alreadySettled, changedSettlement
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

    /// Public commitment coordinates. The digest is SHA-256 of exact
    /// durable terminal-observation bytes, not a caller's success flag.
    /// Both sides must establish these independently through trusted
    /// custody/commitment evidence before using the terminal primitive.
    struct TerminalCommitment: Equatable, Sendable {
        let dispatchID: UUID
        let commitID: UUID
        let observationDigest: Data

        fileprivate var valid: Bool {
            let zero = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
            return dispatchID != zero && commitID != zero && dispatchID != commitID &&
                observationDigest.count == 32 && observationDigest.contains(where: { $0 != 0 })
        }
    }

    private struct Terminal: Codable {
        let version: Int
        let transcriptDigest: Data
        let leaseID: UUID
        let challenge: Data
        let dispatchID: UUID
        let commitID: UUID
        let observationDigest: Data
    }

    private struct TerminalWire: Codable {
        let version: Int
        let assertion: Data
        let proof: Data
    }

    private static func terminalKey(_ channel: SymmetricKey, transcript: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: channel, salt: transcript,
            info: Data("security-agent/enrollment-continuation/terminal-key/v1\u{0}".utf8),
            outputByteCount: 32)
    }

    private static func terminalMessage(_ assertion: Data) -> Data {
        Data("security-agent/enrollment-continuation/client-terminal/v1\u{0}".utf8) + assertion
    }

    private static func terminalBytes(transcript: Data, lease: UUID, challenge: Data,
        commitment: TerminalCommitment) throws -> Data {
        guard commitment.valid else { throw Failure.invalidTerminal }
        return try encode(Terminal(version: 1, transcriptDigest: transcript, leaseID: lease,
            challenge: challenge, dispatchID: commitment.dispatchID, commitID: commitment.commitID,
            observationDigest: commitment.observationDigest), limit: 2048)
    }

    /// Exact canonical server settlement record, scoped to the original
    /// request, verified grant, terminal proof and independent commitment.
    /// This records an observed settlement, never an activation capability.
    private struct Settlement: Codable {
        let version: Int
        let requestID: UUID
        let transcriptDigest: Data
        let leaseID: UUID
        let terminalDigest: Data
        let dispatchID: UUID
        let commitID: UUID
        let observationDigest: Data
    }

    private struct SettlementWire: Codable {
        let version: Int
        let record: Data
        let signature: Data
    }

    struct VerifiedSettlement: Equatable, Sendable {
        let requestID: UUID
        let leaseID: UUID
        let recordDigest: Data
        fileprivate init(requestID: UUID, leaseID: UUID, record: Data) {
            self.requestID = requestID; self.leaseID = leaseID; recordDigest = digest(record)
        }
    }

    private static func settlementRecord(requestID: UUID, transcript: Data, lease: UUID,
        acknowledgment: Data, commitment: TerminalCommitment) throws -> Data {
        guard commitment.valid, (1...8192).contains(acknowledgment.count) else { throw Failure.invalidSettlement }
        return try encode(Settlement(version: 1, requestID: requestID, transcriptDigest: transcript,
            leaseID: lease, terminalDigest: digest(acknowledgment), dispatchID: commitment.dispatchID,
            commitID: commitment.commitID, observationDigest: commitment.observationDigest), limit: 2048)
    }

    private static func settlementMessage(_ record: Data) -> Data {
        Data("security-agent/enrollment-continuation/server-settlement/v1\u{0}".utf8) + record
    }

    /// Client-only verification of a signed historical settlement receipt.
    /// The grant must have been independently verified, the acknowledgment
    /// must be the exact bytes actually dispatched on that same stream.
    /// A valid signature is not proof of current roster liveness.
    /// No retry, marker deletion, activation or network authority.
    static func verifySettlement(_ bytes: Data, grant: VerifiedGrant, exactAcknowledgment: Data,
        expected: TerminalCommitment, readPersistedPin: () throws -> Data,
        verifyOwner: () throws -> Void, now: () -> ContinuousClock.Instant = { ContinuousClock().now }) throws -> VerifiedSettlement {
        func check() throws {
            guard now() < grant.deadline, !Task.isCancelled else { throw Failure.expired }
            try verifyOwner()
            guard try readPersistedPin() == grant.receipt.signingPublicKey else { throw Failure.pinChanged }
            guard now() < grant.deadline, !Task.isCancelled else { throw Failure.expired }
        }
        try check()
        let expectedRecord = try settlementRecord(requestID: grant.receipt.requestID,
            transcript: grant.transcriptDigest, lease: grant.leaseID,
            acknowledgment: exactAcknowledgment, commitment: expected)
        guard (1...8192).contains(bytes.count),
              let wire = try? JSONDecoder().decode(SettlementWire.self, from: bytes), wire.version == 1,
              try encode(wire, limit: 8192) == bytes, wire.record == expectedRecord, wire.signature.count == 64
            else { throw Failure.invalidSettlement }
        let signer = try Curve25519.Signing.PublicKey(rawRepresentation: grant.receipt.signingPublicKey)
        guard signer.isValidSignature(wire.signature, for: settlementMessage(wire.record)) else {
            throw Failure.invalidSignature
        }
        try check()
        return VerifiedSettlement(requestID: grant.receipt.requestID, leaseID: grant.leaseID, record: wire.record)
    }

    /// Mac-side one-shot terminal verifier. Exact issued bytes and lease
    /// scope MUST come from the actual retained Rust owner, not the SACA
    /// payload. This verifies channel possession and the exact commitment
    /// assertion; it cannot independently attest iOS storage or authorize
    /// activation. A durable replay fence and current authoritative roster
    /// still belong to the production owner.
    actor TerminalVerifier {
        private let key: SymmetricKey
        private let context: Context
        private let issued: Wire
        private let transcript: Data
        private let lease: UUID
        private let challenge: Data
        private let deadline: ContinuousClock.Instant
        private let now: @Sendable () -> ContinuousClock.Instant
        private var spent = false

        init(context: Context, exactIssuedGrant: Data, expectedLease: UUID, expectedChallenge: Data,
            authenticatedExporter: SymmetricKey, ownerDeadline: ContinuousClock.Instant,
            now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock().now }) throws {
            guard now() < ownerDeadline, (1...8192).contains(exactIssuedGrant.count),
                  let wire = try? JSONDecoder().decode(Wire.self, from: exactIssuedGrant), wire.version == 1,
                  try encode(wire, limit: 8192) == exactIssuedGrant,
                  (1...2048).contains(wire.grant.count), wire.signature.count == 64,
                  wire.receiptSignature.count == 64, wire.channelProof.count == 32,
                  let grant = try? JSONDecoder().decode(Grant.self, from: wire.grant),
                  try encode(grant, limit: 2048) == wire.grant,
                  try validGrant(grant, context: context, receipt: wire.receipt),
                  grant.leaseID == expectedLease, grant.serverChallenge == expectedChallenge
                else { throw Failure.invalidGrant }
            let channel = try channelKey(authenticatedExporter, context: context)
            guard HMAC<SHA256>.isValidAuthenticationCode(wire.channelProof,
                authenticating: proofMessage(grant: wire.grant, signature: wire.signature,
                    receiptSignature: wire.receiptSignature), using: channel) else { throw Failure.invalidChannel }
            let transcript = digest(exactIssuedGrant)
            self.transcript = transcript
            self.context = context
            self.issued = wire
            key = terminalKey(channel, transcript: transcript)
            lease = expectedLease
            challenge = expectedChallenge
            deadline = ownerDeadline
            self.now = now
        }

        func verify(_ bytes: Data, expected: TerminalCommitment,
            readExpectedCommitment: () throws -> TerminalCommitment,
            verifyOwner: () throws -> Void) throws {
            guard !spent else { throw Failure.spent }
            spent = true
            try check()
            try verifyOwner()
            guard try readExpectedCommitment() == expected else { throw Failure.changedCommitment }
            let exact = try terminalBytes(transcript: transcript, lease: lease, challenge: challenge,
                commitment: expected)
            guard (1...8192).contains(bytes.count),
                  let wire = try? JSONDecoder().decode(TerminalWire.self, from: bytes), wire.version == 1,
                  try encode(wire, limit: 8192) == bytes,
                  wire.assertion == exact, wire.proof.count == 32,
                  HMAC<SHA256>.isValidAuthenticationCode(wire.proof,
                      authenticating: terminalMessage(exact), using: key)
                else { throw Failure.invalidTerminal }
            try verifyOwner()
            guard try readExpectedCommitment() == expected else { throw Failure.changedCommitment }
            try verifyOwner()
            try check()
        }

        /// Verify SACA once, then persist a settlement record under the
        /// retained authoritative owner. The insert MUST be atomic and
        /// durable, indexed by original request ID (not a fresh lease).
        /// Existing or uncertain inserts are recovery-only; no re-sign.
        /// The injected store is a contract, not an implemented daemon.
        func verifyAndSettle(_ acknowledgment: Data, expected: TerminalCommitment,
            readExpectedCommitment: () throws -> TerminalCommitment,
            signingKey: Curve25519.Signing.PrivateKey, readPersistedSigner: () throws -> Data,
            verifyOwner: () throws -> Void, readRecord: (UUID) throws -> Data?,
            insertIfAbsent: (UUID, Data) throws -> ImmutableIdentityInstaller.InsertResult) throws -> Data {
            // Verification consumes this actor even when later persistence fails.
            try verify(acknowledgment, expected: expected, readExpectedCommitment: readExpectedCommitment,
                verifyOwner: verifyOwner)
            let pin = signingKey.publicKey.rawRepresentation
            let requestID = context.expected.requestID
            func checkCurrent() throws {
                try check()
                try verifyOwner()
                guard try readPersistedSigner() == pin else { throw Failure.pinChanged }
                guard try readExpectedCommitment() == expected else { throw Failure.changedCommitment }
                try verifyOwner()
                try check()
            }
            try checkCurrent()
            guard signingKey.publicKey.isValidSignature(issued.signature, for: signingMessage(issued.grant)) else {
                throw Failure.invalidSignature
            }
            _ = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: issued.receipt,
                signature: issued.receiptSignature, trust: .init(signingPublicKey: pin, expected: context.expected))
            let record = try settlementRecord(requestID: requestID, transcript: transcript, lease: lease,
                acknowledgment: acknowledgment, commitment: expected)
            if let existing = try readRecord(requestID) {
                throw existing == record ? Failure.alreadySettled : Failure.changedSettlement
            }
            try checkCurrent()
            let result = try insertIfAbsent(requestID, record)
            try checkCurrent()
            guard try readRecord(requestID) == record else { throw Failure.changedSettlement }
            guard result == .inserted else { throw Failure.alreadySettled }
            let signature = try signingKey.signature(for: settlementMessage(record))
            let bytes = try encode(SettlementWire(version: 1, record: record, signature: signature), limit: 8192)
            try checkCurrent()
            guard try readRecord(requestID) == record else { throw Failure.changedSettlement }
            try checkCurrent()
            return bytes
        }

        func abandon() { spent = true }

        private func check() throws {
            guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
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

    /// Transfer the terminal secret once from the grant actor to the
    /// synchronous native custody owner. Lock guards only private state;
    /// never hold it across a callback. No network or activation authority.
    /// The owner may release the proof only after successful post-readback.
    final class TerminalPreparation: @unchecked Sendable {
        let context: Context
        let leaseID: UUID
        let deadline: ContinuousClock.Instant
        let commitment: TerminalCommitment
        private let pin: Data
        private let key: SymmetricKey
        private let transcript: Data
        private let challenge: Data
        private let now: @Sendable () -> ContinuousClock.Instant
        private enum State { case ready, preparing, prepared(Data), spent }
        private let lock = NSLock()
        private var state: State = .ready

        fileprivate init(context: Context, grant: VerifiedGrant, pin: Data, key: SymmetricKey,
                         commitment: TerminalCommitment, now: @escaping @Sendable () -> ContinuousClock.Instant) {
            self.context = context; leaseID = grant.leaseID; deadline = grant.deadline
            self.commitment = commitment; self.pin = pin; self.key = key
            transcript = grant.transcriptDigest; challenge = grant.serverChallenge; self.now = now
        }

        private func locked<T>(_ body: () throws -> T) rethrows -> T {
            lock.lock()
            defer { lock.unlock() }
            return try body()
        }

        func invalidate() { locked { state = .spent } }

        private func check() throws {
            guard Thread.isMainThread else { throw Failure.invalidContext }
            guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
            try locked {
                guard case .preparing = state else { throw Failure.spent }
            }
        }

        /// Must execute synchronously inside a fresh native/Keychain read
        /// session. A typed observation is historical unless the caller holds
        /// and revalidates custody. Nothing is returned to the inspector.
        func prepare(observation: EnrollmentTerminalObservationPolicy.VerifiedObservation,
                     readPersistedPin: () throws -> Data, verifyOwner: () throws -> Void) throws {
            try locked {
                guard case .ready = state else { state = .spent; throw Failure.spent }
                state = .preparing
            }
            do {
                try check()
                try verifyOwner()
                guard observation.dispatchID == commitment.dispatchID,
                      observation.commitID == commitment.commitID,
                      observation.observationDigest == commitment.observationDigest else {
                    throw Failure.changedCommitment
                }
                guard try readPersistedPin() == pin else { throw Failure.pinChanged }
                let assertion = try terminalBytes(transcript: transcript, lease: leaseID, challenge: challenge,
                    commitment: commitment)
                let proof = Data(HMAC<SHA256>.authenticationCode(for: terminalMessage(assertion), using: key))
                let bytes = try encode(TerminalWire(version: 1, assertion: assertion, proof: proof), limit: 8192)
                try verifyOwner()
                guard try readPersistedPin() == pin else { throw Failure.pinChanged }
                try verifyOwner()
                try check()
                try locked {
                    guard case .preparing = state else { throw Failure.spent }
                    state = .prepared(bytes)
                }
            } catch {
                invalidate()
                throw error
            }
        }

        /// Called only on successful owner completion, after the second
        /// native/public/Keychain observation has been validated.
        /// Bytes are still not a remote settlement or dispatch authorization.
        func takePrepared() throws -> Data {
            do {
                guard Thread.isMainThread else { throw Failure.invalidContext }
                guard now() < deadline, !Task.isCancelled else { throw Failure.expired }
                return try locked {
                    guard case .prepared(let bytes) = state else { state = .spent; throw Failure.spent }
                    state = .spent
                    return bytes
                }
            } catch {
                invalidate()
                throw error
            }
        }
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
        private var terminalGrant: VerifiedGrant?
        private var transferred: TerminalPreparation?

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

        func abandon() { spent = true; terminalGrant = nil; transferred?.invalidate() }

        func verify(_ bytes: Data, readPersistedPin: () throws -> Data) throws -> VerifiedGrant {
            guard !spent else { terminalGrant = nil; transferred?.invalidate(); throw Failure.spent }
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
            let verified = VerifiedGrant(leaseID: grant.leaseID, serverChallenge: grant.serverChallenge,
                deadline: effective, receipt: receipt, transcriptDigest: digest(bytes))
            terminalGrant = verified
            return verified
        }

        /// Consumes the grant authority before transferring a private
        /// one-shot preparation to the native owner. It cannot coexist
        /// with the direct terminal primitive or be reissued on failure.
        func transferTerminalPreparation(expected: TerminalCommitment) throws -> TerminalPreparation {
            guard let grant = terminalGrant else {
                spent = true
                transferred?.invalidate()
                throw Failure.spent
            }
            terminalGrant = nil
            try check(grant.deadline)
            guard expected.valid else { throw Failure.invalidTerminal }
            let preparation = TerminalPreparation(context: context, grant: grant, pin: pin,
                key: terminalKey(key, transcript: grant.transcriptDigest), commitment: expected, now: now)
            transferred = preparation
            return preparation
        }

        /// One shot after verified SACG, under the original deadline. The
        /// trusted local reader must freshly verify the exact durable terminal
        /// observation and native/public stores under retained custody.
        /// No network dispatch, activation, or local marker retirement here.
        func terminalAcknowledgment(expected: TerminalCommitment,
            readCommitment: () throws -> TerminalCommitment,
            readPersistedPin: () throws -> Data,
            verifyOwner: () throws -> Void) throws -> Data {
            guard let grant = terminalGrant else {
                spent = true
                transferred?.invalidate()
                throw Failure.spent
            }
            terminalGrant = nil
            try check(grant.deadline)
            try verifyOwner()
            guard try readPersistedPin() == pin else { throw Failure.pinChanged }
            guard try readCommitment() == expected else { throw Failure.changedCommitment }
            let assertion = try terminalBytes(transcript: grant.transcriptDigest,
                lease: grant.leaseID, challenge: grant.serverChallenge, commitment: expected)
            let proof = Data(HMAC<SHA256>.authenticationCode(for: terminalMessage(assertion),
                using: terminalKey(key, transcript: grant.transcriptDigest)))
            let bytes = try encode(TerminalWire(version: 1, assertion: assertion, proof: proof), limit: 8192)
            try verifyOwner()
            guard try readCommitment() == expected else { throw Failure.changedCommitment }
            guard try readPersistedPin() == pin else { throw Failure.pinChanged }
            try verifyOwner()
            try check(grant.deadline)
            return bytes
        }

        private func check(_ limit: ContinuousClock.Instant) throws {
            guard now() < limit, !Task.isCancelled else { throw Failure.expired }
        }
    }
}
