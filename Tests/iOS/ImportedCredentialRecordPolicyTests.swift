import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class ImportedCredentialRecordPolicyTests: XCTestCase {
    private let generation = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    private let privateKey = Data(repeating: 0x31, count: 32)

    private func binding(generationID: UUID? = nil, privateKey: Data? = nil) throws -> ImportedCredentialBinding {
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey ?? self.privateKey)
        return ImportedCredentialBinding(
            generationID: generationID ?? generation,
            clientPublicKey: key.publicKey.rawRepresentation.base64EncodedString()
        )
    }

    func testRecordRoundTripsOnlyForExactGenerationAndDerivedPublicKey() throws {
        let expected = try binding()
        let record = try ImportedCredentialRecordPolicy.make(privateKey: privateKey, binding: expected)
        XCTAssertEqual(record.source, ImportedCredentialBinding.source)
        XCTAssertEqual(record.generationID, generation)
        XCTAssertEqual(try ImportedCredentialRecordPolicy.validate(record, binding: expected), privateKey)

        let bytes = try ImportedCredentialRecordPolicy.encode(record)
        XCTAssertEqual(try ImportedCredentialRecordPolicy.decode(bytes, binding: expected), privateKey)
        let encoded = String(decoding: bytes, as: UTF8.self)
        XCTAssertFalse(encoded.contains("iphone.privateKey"))
        XCTAssertFalse(encoded.contains("wireguard.preSharedKey"))
    }

    func testWrongGenerationAndWrongPublicKeyReject() throws {
        let expected = try binding()
        let record = try ImportedCredentialRecordPolicy.make(privateKey: privateKey, binding: expected)
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(
            record, binding: try binding(generationID: UUID())
        ))

        let otherPrivate = Data(repeating: 0x32, count: 32)
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, binding: try binding(privateKey: otherPrivate)
        ))
    }

    func testMalformedAndZeroPrivateKeysReject() throws {
        let expected = try binding()
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: Data(repeating: 0, count: 32), binding: expected
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: Data(repeating: 0x01, count: 31), binding: expected
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.decode(Data("{}".utf8), binding: expected))
    }

    func testTamperedStoredPrivateKeyCannotBeReturned() throws {
        let expected = try binding()
        let record = try ImportedCredentialRecordPolicy.make(privateKey: privateKey, binding: expected)
        let tampered = ImportedCredentialSecretRecord(
            source: record.source,
            generationID: record.generationID,
            clientPublicKey: record.clientPublicKey,
            privateKey: Data(repeating: 0x32, count: 32)
        )
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(tampered, binding: expected))
    }
}
