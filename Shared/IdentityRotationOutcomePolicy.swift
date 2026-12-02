import Foundation
import CryptoKit

/// Historical evidence of a signed candidate-enrollment assertion, not a
/// current roster observation, handshake proof, cutover or revoke authority.
/// The independently trusted owner must supply the exact expected context.
enum IdentityRotationOutcomePolicy {
    struct Expected: Codable, Equatable, Sendable {
        let intent: IdentityRotationIntentPolicy.Intent
        let daemonGeneration: UUID
        let candidateSlot: UInt8

        var isValid: Bool {
            intent.isValid && daemonGeneration.uuidString != "00000000-0000-0000-0000-000000000000" &&
            (2...254).contains(Int(candidateSlot)) && candidateSlot != intent.roster.oldSlot
        }
    }

    struct Assertion: Codable, Equatable, Sendable {
        let version: Int
        let expected: Expected
        let committedRevision: UInt64
        let oldPeerRetained: Bool

        init(expected: Expected, committedRevision: UInt64, oldPeerRetained: Bool) {
            version = 1
            self.expected = expected
            self.committedRevision = committedRevision
            self.oldPeerRetained = oldPeerRetained
        }

        var isValid: Bool {
            version == 1 && expected.isValid && oldPeerRetained &&
            committedRevision == expected.intent.roster.revision + 1
        }
    }

    struct HistoricalEvidence {
        let assertion: Assertion
        fileprivate init(_ assertion: Assertion) { self.assertion = assertion }
    }

    private struct Record: Codable {
        let version: Int
        let assertionBytes: Data
        let signature: Data
    }

    enum Failure: Error, Equatable {
        case invalidContext, invalidAssertion, invalidSignature, pinChanged
        case alreadyRecorded, conflictingRecord, missingRecord
    }

    static func canonicalAssertion(_ value: Assertion) throws -> Data {
        guard value.isValid else { throw Failure.invalidAssertion }
        return try encode(value, limit: 2048)
    }

    static func signingMessage(_ bytes: Data) -> Data {
        Data("security-agent/rotation/candidate-enrollment-outcome/v1\u{0}".utf8) + bytes
    }

    private static func encode<T: Encodable>(_ value: T, limit: Int) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(value)
        guard (1...limit).contains(bytes.count) else { throw Failure.invalidAssertion }
        return bytes
    }

    private static func verify(_ record: Record, expected: Expected, pin: Data) throws -> Assertion {
        guard expected.isValid, pin.count == 32, pin.contains(where: { $0 != 0 }),
              pin != Data(base64Encoded: expected.intent.binding.serverPublicKey),
              pin != Data(base64Encoded: expected.intent.binding.activePublicKey),
              pin != Data(base64Encoded: expected.intent.candidatePublicKey)
            else { throw Failure.invalidContext }
        guard record.version == 1, (1...2048).contains(record.assertionBytes.count),
              let assertion = try? JSONDecoder().decode(Assertion.self, from: record.assertionBytes),
              assertion.expected == expected, try canonicalAssertion(assertion) == record.assertionBytes
            else { throw Failure.invalidAssertion }
        guard record.signature.count == 64,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pin),
              key.isValidSignature(record.signature, for: signingMessage(record.assertionBytes))
            else { throw Failure.invalidSignature }
        return assertion
    }

    /// Caller holds the cross-store lease. Verify exact durable dispatch
    /// reservation before and after insert; a duplicate is recovery-only.
    static func persist(expected: Expected, assertionBytes: Data, signature: Data,
                        readPin: () throws -> Data, verifyReservation: () throws -> Void,
                        readRecord: () throws -> Data?,
                        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        guard expected.isValid else { throw Failure.invalidContext }
        try verifyReservation()
        let pin = try readPin()
        let record = Record(version: 1, assertionBytes: assertionBytes, signature: signature)
        _ = try verify(record, expected: expected, pin: pin)
        let bytes = try encode(record, limit: 4096)
        if let existing = try readRecord() {
            throw existing == bytes ? Failure.alreadyRecorded : Failure.conflictingRecord
        }
        try verifyReservation()
        guard try readPin() == pin else { throw Failure.pinChanged }
        let result = try insertIfAbsent(bytes)
        _ = try recover(expected: expected, readPin: {
            guard try readPin() == pin else { throw Failure.pinChanged }
            return pin
        }, verifyReservation: verifyReservation, readRecord: {
            guard let current = try readRecord() else { throw Failure.missingRecord }
            guard current == bytes else { throw Failure.conflictingRecord }
            return current
        })
        guard result == .inserted else { throw Failure.alreadyRecorded }
    }

    /// No mutation or resend permission. Current independent pin and exact
    /// reservation are required; a missing record leaves outcome ambiguous.
    static func recover(expected: Expected, readPin: () throws -> Data,
                        verifyReservation: () throws -> Void,
                        readRecord: () throws -> Data?) throws -> HistoricalEvidence {
        guard expected.isValid else { throw Failure.invalidContext }
        try verifyReservation()
        let pin = try readPin()
        guard let bytes = try readRecord() else { throw Failure.missingRecord }
        guard (1...4096).contains(bytes.count),
              let record = try? JSONDecoder().decode(Record.self, from: bytes),
              try encode(record, limit: 4096) == bytes else { throw Failure.conflictingRecord }
        let assertion = try verify(record, expected: expected, pin: pin)
        try verifyReservation()
        guard try readPin() == pin else { throw Failure.pinChanged }
        guard let after = try readRecord() else { throw Failure.missingRecord }
        guard after == bytes else { throw Failure.conflictingRecord }
        return HistoricalEvidence(assertion)
    }
}
