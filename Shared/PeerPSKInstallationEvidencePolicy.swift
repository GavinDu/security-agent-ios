import Foundation
import CryptoKit

/// Historical Mac installation assertion. Signature authenticates the
/// independently pinned Mac signer; a domain-separated PSK proof binds
/// the assertion to the exact locally staged secret. Neither proves
/// current daemon state, bilateral commit, or authority to activate.
enum PeerPSKInstallationEvidencePolicy {
    struct Expected: Codable, Equatable, Sendable {
        let serverPublicKey: String
        let requirement: PeerPSKRequirement
        let daemonGeneration: UUID
        let rosterEpoch: UUID
        let rosterRevision: UInt64
        let challenge: Data

        var isValid: Bool {
            requirement.isValid(serverPublicKey: serverPublicKey) &&
            daemonGeneration.uuidString != "00000000-0000-0000-0000-000000000000" &&
            rosterEpoch.uuidString != "00000000-0000-0000-0000-000000000000" &&
            rosterRevision > 0 && challenge.count == 32 && challenge.contains(where: { $0 != 0 })
        }
    }

    struct Assertion: Codable, Equatable, Sendable {
        let version: Int
        let expected: Expected
        let installed: Bool
        init(expected: Expected) {
            version = 1
            self.expected = expected
            installed = true
        }
    }

    struct HistoricalEvidence {
        let assertion: Assertion
        fileprivate init(_ assertion: Assertion) { self.assertion = assertion }
    }

    private struct Record: Codable {
        let version: Int
        let assertionBytes: Data
        let proof: Data
        let signature: Data
    }

    enum Failure: Error, Equatable {
        case invalidContext, invalidAssertion, invalidProof, invalidSignature
        case missingStage, changedStage, changedPin, missingRecord, conflictingRecord, alreadyRecorded
    }

    private static func encode<T: Encodable>(_ value: T, limit: Int) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(value)
        guard (1...limit).contains(bytes.count) else { throw Failure.invalidAssertion }
        return bytes
    }

    static func canonicalAssertion(_ assertion: Assertion) throws -> Data {
        guard assertion.version == 1, assertion.expected.isValid, assertion.installed
            else { throw Failure.invalidAssertion }
        return try encode(assertion, limit: 2048)
    }

    private static func proofKey(secret: Data, expected: Expected) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret),
            salt: expected.challenge, info: Data("security-agent/psk-installation-proof/key/v1".utf8),
            outputByteCount: 32)
    }

    private static func proofMessage(_ bytes: Data) -> Data {
        Data("security-agent/psk-installation-proof/mac-to-client/v1\u{0}".utf8) + bytes
    }

    /// Trusted issuer primitive only; genuine fenced daemon readback and
    /// exact staged secret custody must precede use by a future owner.
    /// The proof and signed payload stay in the confidential control plane.
    static func makeProof(assertion: Assertion, secret: Data) throws -> Data {
        guard secret.count == 32, secret.contains(where: { $0 != 0 }) else { throw Failure.invalidProof }
        let bytes = try canonicalAssertion(assertion)
        return Data(HMAC<SHA256>.authenticationCode(for: proofMessage(bytes),
            using: proofKey(secret: secret, expected: assertion.expected)))
    }

    /// Verify an independently obtained installed-secret proof without
    /// exporting the local staged secret or using an ordinary byte compare.
    static func acceptsProof(_ proof: Data, assertion: Assertion, secret: Data) throws -> Bool {
        guard proof.count == 32, secret.count == 32, secret.contains(where: { $0 != 0 }) else { return false }
        let bytes = try canonicalAssertion(assertion)
        return HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: proofMessage(bytes),
            using: proofKey(secret: secret, expected: assertion.expected))
    }

    static func signingMessage(assertionBytes: Data, proof: Data) -> Data {
        // Fixed 32-byte proof, followed by the canonical assertion.
        Data("security-agent/psk-installation-assertion/v1\u{0}".utf8) + proof + assertionBytes
    }

    private static func verify(_ record: Record, expected: Expected, pin: Data, stage: Data) throws -> Assertion {
        guard expected.isValid, pin.count == 32, pin.contains(where: { $0 != 0 }),
              pin != Data(base64Encoded: expected.serverPublicKey),
              pin != Data(base64Encoded: expected.requirement.clientPublicKey)
            else { throw Failure.invalidContext }
        guard record.version == 1, (1...2048).contains(record.assertionBytes.count),
              let assertion = try? JSONDecoder().decode(Assertion.self, from: record.assertionBytes),
              assertion.expected == expected, try canonicalAssertion(assertion) == record.assertionBytes
            else { throw Failure.invalidAssertion }
        guard record.proof.count == 32, record.signature.count == 64,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pin),
              key.isValidSignature(record.signature,
                for: signingMessage(assertionBytes: record.assertionBytes, proof: record.proof))
            else { throw Failure.invalidSignature }
        // Reuse canonical v2 secret validation on the frozen STAGING record,
        // not the actual transport selector or committed Keychain account.
        guard let secret = try PeerPSKBindingPolicy.select(serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.requirement.clientPublicKey, legacyPresent: false,
            boundRecord: stage, requirement: expected.requirement),
              HMAC<SHA256>.isValidAuthenticationCode(record.proof,
                authenticating: proofMessage(record.assertionBytes),
                using: proofKey(secret: secret, expected: expected))
            else { throw Failure.invalidProof }
        return assertion
    }

    /// Single insert under the trusted local mutation fence. An interrupted
    /// write is recovery-only. No committed secret writer or profile change.
    static func persist(expected: Expected, assertionBytes: Data, proof: Data, signature: Data,
        verifyLocalState: () throws -> Void, readPin: () throws -> Data, readStage: () throws -> Data?,
        readRecord: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult)
        throws {
        try verifyLocalState()
        let pin = try readPin()
        guard let stage = try readStage() else { throw Failure.missingStage }
        let record = Record(version: 1, assertionBytes: assertionBytes, proof: proof, signature: signature)
        _ = try verify(record, expected: expected, pin: pin, stage: stage)
        let bytes = try encode(record, limit: 4096)
        if let existing = try readRecord() {
            throw existing == bytes ? Failure.alreadyRecorded : Failure.conflictingRecord
        }
        try verifyLocalState()
        guard try readPin() == pin else { throw Failure.changedPin }
        guard try readStage() == stage else { throw Failure.changedStage }
        let result = try insertIfAbsent(bytes)
        _ = try recover(expected: expected, verifyLocalState: verifyLocalState, readPin: {
            guard try readPin() == pin else { throw Failure.changedPin }
            return pin
        }, readStage: {
            guard try readStage() == stage else { throw Failure.changedStage }
            return stage
        }, readRecord: {
            guard let current = try readRecord() else { throw Failure.missingRecord }
            guard current == bytes else { throw Failure.conflictingRecord }
            return current
        })
        guard result == .inserted else { throw Failure.alreadyRecorded }
    }

    static func recover(expected: Expected, verifyLocalState: () throws -> Void,
        readPin: () throws -> Data, readStage: () throws -> Data?, readRecord: () throws -> Data?)
        throws -> HistoricalEvidence {
        try verifyLocalState()
        let pin = try readPin()
        guard let stage = try readStage() else { throw Failure.missingStage }
        guard let bytes = try readRecord() else { throw Failure.missingRecord }
        guard (1...4096).contains(bytes.count),
              let record = try? JSONDecoder().decode(Record.self, from: bytes),
              try encode(record, limit: 4096) == bytes else { throw Failure.conflictingRecord }
        let assertion = try verify(record, expected: expected, pin: pin, stage: stage)
        try verifyLocalState()
        guard try readPin() == pin else { throw Failure.changedPin }
        guard try readStage() == stage else { throw Failure.changedStage }
        guard try readRecord() == bytes else { throw Failure.conflictingRecord }
        return HistoricalEvidence(assertion)
    }
}
