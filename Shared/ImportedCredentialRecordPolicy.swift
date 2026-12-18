import CryptoKit
import Foundation

/// One immutable imported WireGuard secret generation. This value is encoded
/// only inside a device-only Keychain item; never put it in App Group files,
/// UserDefaults, provider configuration, logs, or QR previews.
struct ImportedCredentialSecretRecord: Codable, Equatable {
    let source: String
    let generationID: UUID
    let clientPublicKey: String
    let privateKey: Data
}

enum ImportedCredentialRecordPolicy {
    enum Failure: Error {
        case invalidBinding
        case invalidPrivateKey
        case publicKeyMismatch
        case malformedRecord
    }

    static func make(privateKey: Data, binding: ImportedCredentialBinding) throws -> ImportedCredentialSecretRecord {
        guard binding.isValid() else { throw Failure.invalidBinding }
        guard WireGuardPrivateIdentityPolicy.accepts(privateKey) else { throw Failure.invalidPrivateKey }
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let derived = key.publicKey.rawRepresentation.base64EncodedString()
        guard derived == binding.clientPublicKey else { throw Failure.publicKeyMismatch }
        return ImportedCredentialSecretRecord(
            source: ImportedCredentialBinding.source,
            generationID: binding.generationID,
            clientPublicKey: derived,
            privateKey: privateKey
        )
    }

    static func validate(_ record: ImportedCredentialSecretRecord,
                         binding: ImportedCredentialBinding) throws -> Data {
        guard binding.isValid(), record.source == ImportedCredentialBinding.source,
              record.generationID == binding.generationID,
              record.clientPublicKey == binding.clientPublicKey else {
            throw Failure.invalidBinding
        }
        guard WireGuardPrivateIdentityPolicy.accepts(record.privateKey) else {
            throw Failure.invalidPrivateKey
        }
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: record.privateKey)
        guard key.publicKey.rawRepresentation.base64EncodedString() == binding.clientPublicKey else {
            throw Failure.publicKeyMismatch
        }
        return record.privateKey
    }

    static func encode(_ record: ImportedCredentialSecretRecord) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(record)
    }

    static func decode(_ bytes: Data, binding: ImportedCredentialBinding) throws -> Data {
        do {
            let record = try JSONDecoder().decode(ImportedCredentialSecretRecord.self, from: bytes)
            return try validate(record, binding: binding)
        } catch let failure as Failure {
            throw failure
        } catch {
            throw Failure.malformedRecord
        }
    }
}
