import CryptoKit
import Foundation

/// One immutable imported WireGuard secret generation. This value is encoded
/// only inside a device-only Keychain item; never put it in App Group files,
/// UserDefaults, provider configuration, logs, or QR previews.
struct ImportedCredentialSecretRecord: Codable, Equatable {
    let source: String
    let generationID: UUID
    let serverPublicKey: String
    let clientPublicKey: String
    let privateKey: Data
    let preSharedKey: Data?
}

enum ImportedCredentialRecordPolicy {
    enum Failure: Error {
        case invalidBinding
        case invalidServerKey
        case invalidPrivateKey
        case invalidPreSharedKey
        case publicKeyMismatch
        case malformedRecord
    }

    static func make(privateKey: Data, preSharedKey: Data?, serverPublicKey: String,
                     binding: ImportedCredentialBinding) throws -> ImportedCredentialSecretRecord {
        guard binding.isValid() else { throw Failure.invalidBinding }
        guard CanonicalWireGuardPublicKeyPolicy.accepts(serverPublicKey),
              serverPublicKey != binding.clientPublicKey else { throw Failure.invalidServerKey }
        guard WireGuardPrivateIdentityPolicy.accepts(privateKey) else { throw Failure.invalidPrivateKey }
        if let preSharedKey {
            guard preSharedKey.count == 32, preSharedKey.contains(where: { $0 != 0 }) else {
                throw Failure.invalidPreSharedKey
            }
        }
        guard binding.hasPreSharedKey == (preSharedKey != nil) else { throw Failure.invalidBinding }
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let derived = key.publicKey.rawRepresentation.base64EncodedString()
        guard derived == binding.clientPublicKey else { throw Failure.publicKeyMismatch }
        return ImportedCredentialSecretRecord(
            source: ImportedCredentialBinding.source,
            generationID: binding.generationID,
            serverPublicKey: serverPublicKey,
            clientPublicKey: derived,
            privateKey: privateKey,
            preSharedKey: preSharedKey
        )
    }

    static func validate(_ record: ImportedCredentialSecretRecord, serverPublicKey: String,
                         binding: ImportedCredentialBinding) throws -> (privateKey: Data, preSharedKey: Data?) {
        guard binding.isValid(), record.source == ImportedCredentialBinding.source,
              record.generationID == binding.generationID,
              record.serverPublicKey == serverPublicKey,
              record.clientPublicKey == binding.clientPublicKey,
              CanonicalWireGuardPublicKeyPolicy.accepts(serverPublicKey),
              serverPublicKey != binding.clientPublicKey,
              binding.hasPreSharedKey == (record.preSharedKey != nil) else {
            throw Failure.invalidBinding
        }
        guard WireGuardPrivateIdentityPolicy.accepts(record.privateKey) else {
            throw Failure.invalidPrivateKey
        }
        if let preSharedKey = record.preSharedKey {
            guard preSharedKey.count == 32, preSharedKey.contains(where: { $0 != 0 }) else {
                throw Failure.invalidPreSharedKey
            }
        }
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: record.privateKey)
        guard key.publicKey.rawRepresentation.base64EncodedString() == binding.clientPublicKey else {
            throw Failure.publicKeyMismatch
        }
        return (record.privateKey, record.preSharedKey)
    }

    static func encode(_ record: ImportedCredentialSecretRecord) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(record)
    }

    static func decode(_ bytes: Data, serverPublicKey: String,
                       binding: ImportedCredentialBinding) throws -> (privateKey: Data, preSharedKey: Data?) {
        do {
            let record = try JSONDecoder().decode(ImportedCredentialSecretRecord.self, from: bytes)
            return try validate(record, serverPublicKey: serverPublicKey, binding: binding)
        } catch let failure as Failure {
            throw failure
        } catch {
            throw Failure.malformedRecord
        }
    }
}
