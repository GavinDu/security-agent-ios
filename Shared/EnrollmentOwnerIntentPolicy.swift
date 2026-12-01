import Foundation

/// Durable historical owner intent, recorded BEFORE freshness exchange.
/// The trusted owner supplies independently authorized context, never
/// values taken from the receipt being verified. This is not remote
/// authorization, proof of peer liveness, a claim, or profile activation.
enum EnrollmentOwnerIntentPolicy {
    typealias Expected = MacEnrollmentAddressReceipt.Expected
    enum Failure: Error, Equatable {
        case invalidContext, missingIntent, conflictingIntent, pinChanged, alreadyReserved
    }
    enum Mode: Equatable { case historicalOrInsert, freshExchange }
    struct Scope: Equatable, Sendable {
        let requestID: UUID
        let serverPublicKey: String
        let clientPublicKey: String
    }
    struct Recovered {
        let expected: Expected
        let daemonGeneration: UUID
        fileprivate init(expected: Expected, daemonGeneration: UUID) {
            self.expected = expected
            self.daemonGeneration = daemonGeneration
        }
    }
    /// Historical only: cannot be passed to a fresh claim or activation.
    struct RecoveredClaim {
        let intent: Recovered
        let evidence: VerifiedEnrollmentReceiptPolicy.RecoveredEvidence
        fileprivate init(intent: Recovered, evidence: VerifiedEnrollmentReceiptPolicy.RecoveredEvidence) {
            self.intent = intent
            self.evidence = evidence
        }
    }

    /// The caller holds a single cooperative credential mutation lease.
    /// Freeze the exact pin and both canonical records across verification;
    /// a missing claim is unresolved, not authorization to dispatch again.
    static func recoverClaim(scope: Scope, readPin: () throws -> Data,
                             readIntent: () throws -> Data?,
                             readClaim: () throws -> Data?) throws -> RecoveredClaim {
        let pin = try readPin()
        func stablePin() throws -> Data {
            guard try readPin() == pin else { throw Failure.pinChanged }
            return pin
        }
        guard let intentBytes = try readIntent() else { throw Failure.missingIntent }
        func stableIntent() throws -> Data? {
            guard let current = try readIntent() else { throw Failure.missingIntent }
            guard current == intentBytes else { throw Failure.conflictingIntent }
            return current
        }
        let intent = try recover(scope: scope, readPin: stablePin, readIntent: stableIntent)
        guard let claimBytes = try readClaim() else {
            throw VerifiedEnrollmentReceiptPolicy.ClaimError.missingReadback
        }
        func stableClaim() throws -> Data? {
            guard let current = try readClaim() else {
                throw VerifiedEnrollmentReceiptPolicy.ClaimError.missingReadback
            }
            guard current == claimBytes else {
                throw VerifiedEnrollmentReceiptPolicy.ClaimError.conflictingClaim
            }
            return current
        }
        let evidence = try VerifiedEnrollmentReceiptPolicy.recoverEvidence(
            expected: intent.expected, readPersistedPin: stablePin, readClaim: stableClaim)
        _ = try stableIntent()
        _ = try stableClaim()
        _ = try stablePin()
        return RecoveredClaim(intent: intent, evidence: evidence)
    }

    private struct Record: Codable {
        let version: Int
        let requestID: UUID
        let transactionID: UUID
        let serverPublicKey: String
        let clientPublicKey: String
        let rosterEpoch: UUID
        let revision: UInt64
        let slot: UInt8
        let daemonGeneration: UUID
        let signerFingerprint: String
        var expected: Expected {
            .init(requestID: requestID, transactionID: transactionID,
                  serverPublicKey: serverPublicKey, clientPublicKey: clientPublicKey,
                  rosterEpoch: rosterEpoch, revision: revision, slot: slot)
        }
        var scope: Scope {
            .init(requestID: requestID, serverPublicKey: serverPublicKey,
                  clientPublicKey: clientPublicKey)
        }
    }
    private static func nonzero(_ id: UUID) -> Bool {
        id.uuidString != "00000000-0000-0000-0000-000000000000"
    }
    private static func canonical(_ record: Record, pin: Data) throws -> Data {
        guard record.version == 1, nonzero(record.requestID),
              nonzero(record.transactionID), nonzero(record.rosterEpoch),
              nonzero(record.daemonGeneration), record.revision > 0,
              (2...254).contains(Int(record.slot)),
              let fingerprint = EnrollmentSigningPinPolicy.fingerprint(.init(
                serverPublicKey: record.serverPublicKey,
                clientPublicKey: record.clientPublicKey, signingPublicKey: pin)),
              fingerprint == record.signerFingerprint else { throw Failure.invalidContext }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(record)
        guard (1...2048).contains(bytes.count) else { throw Failure.invalidContext }
        return bytes
    }
    private static func stable(_ record: Record, bytes: Data, pin: Data,
                               readPin: () throws -> Data,
                               readIntent: () throws -> Data?) throws -> Recovered {
        guard try readPin() == pin else { throw Failure.pinChanged }
        guard let after = try readIntent() else { throw Failure.missingIntent }
        guard after == bytes else { throw Failure.conflictingIntent }
        guard try readPin() == pin else { throw Failure.pinChanged }
        return Recovered(expected: record.expected, daemonGeneration: record.daemonGeneration)
    }

    /// Insert-only per request. Exact retry is evidence of persisted
    /// intent, not permission to send again or assume current authority.
    /// Fresh exchange requires a newly inserted reservation. Its storage
    /// adapter must throw on a duplicate or ambiguous insertion.
    static func persist(expected: Expected, daemonGeneration: UUID,
                        mode: Mode = .historicalOrInsert,
                        readPin: () throws -> Data,
                        readIntent: () throws -> Data?,
                        insertIfAbsent: (Data) throws -> Void) throws -> Recovered {
        let pin = try readPin()
        guard let fingerprint = EnrollmentSigningPinPolicy.fingerprint(.init(
            serverPublicKey: expected.serverPublicKey, clientPublicKey: expected.clientPublicKey,
            signingPublicKey: pin)) else { throw Failure.invalidContext }
        let record = Record(version: 1, requestID: expected.requestID,
            transactionID: expected.transactionID, serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.clientPublicKey, rosterEpoch: expected.rosterEpoch,
            revision: expected.revision, slot: expected.slot, daemonGeneration: daemonGeneration,
            signerFingerprint: fingerprint)
        let bytes = try canonical(record, pin: pin)
        if let existing = try readIntent() {
            guard existing == bytes else { throw Failure.conflictingIntent }
            guard mode != .freshExchange else { throw Failure.alreadyReserved }
        } else {
            guard try readPin() == pin else { throw Failure.pinChanged }
            try insertIfAbsent(bytes)
        }
        return try stable(record, bytes: bytes, pin: pin, readPin: readPin, readIntent: readIntent)
    }

    /// Read only; scope must be independently known, not discovered from
    /// the receipt or by enumerating Keychain. Recovered context is historical.
    static func recover(scope: Scope, readPin: () throws -> Data,
                        readIntent: () throws -> Data?) throws -> Recovered {
        guard nonzero(scope.requestID) else { throw Failure.invalidContext }
        let pin = try readPin()
        guard let bytes = try readIntent() else { throw Failure.missingIntent }
        guard (1...2048).contains(bytes.count),
              let record = try? JSONDecoder().decode(Record.self, from: bytes),
              record.scope == scope else { throw Failure.conflictingIntent }
        guard try canonical(record, pin: pin) == bytes else { throw Failure.conflictingIntent }
        return try stable(record, bytes: bytes, pin: pin, readPin: readPin, readIntent: readIntent)
    }
}
