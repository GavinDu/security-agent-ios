import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class ImportedCredentialRecordPolicyTests: XCTestCase {
    private let generation = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    private let privateKey = Data(repeating: 0x31, count: 32)
    private let serverPublicKey = Data(repeating: 0x22, count: 32).base64EncodedString()
    private let preSharedKey = Data(repeating: 0x44, count: 32)

    private func binding(generationID: UUID? = nil, privateKey: Data? = nil,
                         hasPreSharedKey: Bool = false) throws -> ImportedCredentialBinding {
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey ?? self.privateKey)
        return ImportedCredentialBinding(
            generationID: generationID ?? generation,
            clientPublicKey: key.publicKey.rawRepresentation.base64EncodedString(),
            hasPreSharedKey: hasPreSharedKey
        )
    }

    func testRecordRoundTripsOnlyForExactGenerationAndDerivedPublicKey() throws {
        let expected = try binding()
        let record = try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: nil, serverPublicKey: serverPublicKey, binding: expected
        )
        XCTAssertEqual(record.source, ImportedCredentialBinding.source)
        XCTAssertEqual(record.generationID, generation)
        XCTAssertEqual(
            try ImportedCredentialRecordPolicy.validate(record, serverPublicKey: serverPublicKey, binding: expected).privateKey,
            privateKey
        )

        let bytes = try ImportedCredentialRecordPolicy.encode(record)
        XCTAssertEqual(
            try ImportedCredentialRecordPolicy.decode(bytes, serverPublicKey: serverPublicKey, binding: expected).privateKey,
            privateKey
        )
        let encoded = String(decoding: bytes, as: UTF8.self)
        XCTAssertFalse(encoded.contains("iphone.privateKey"))
        XCTAssertFalse(encoded.contains("wireguard.preSharedKey"))
    }

    func testWrongGenerationServerAndClientBindingsReject() throws {
        let expected = try binding()
        let record = try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: nil, serverPublicKey: serverPublicKey, binding: expected
        )
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(
            record, serverPublicKey: serverPublicKey, binding: try binding(generationID: UUID())
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(
            record, serverPublicKey: Data(repeating: 0x23, count: 32).base64EncodedString(), binding: expected
        ))

        let otherPrivate = Data(repeating: 0x32, count: 32)
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: nil, serverPublicKey: serverPublicKey,
            binding: try binding(privateKey: otherPrivate)
        ))
    }

    func testMalformedAndZeroPrivateKeysReject() throws {
        let expected = try binding()
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: Data(repeating: 0, count: 32), preSharedKey: nil,
            serverPublicKey: serverPublicKey, binding: expected
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: Data(repeating: 0x01, count: 31), preSharedKey: nil,
            serverPublicKey: serverPublicKey, binding: expected
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.decode(
            Data("{}".utf8), serverPublicKey: serverPublicKey, binding: expected
        ))
    }

    func testOptionalPSKIsStoredAtomicallyAndBoundByPublicPresenceMarker() throws {
        let withPSK = try binding(hasPreSharedKey: true)
        let record = try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: preSharedKey,
            serverPublicKey: serverPublicKey, binding: withPSK
        )
        let bytes = try ImportedCredentialRecordPolicy.encode(record)
        let decoded = try ImportedCredentialRecordPolicy.decode(
            bytes, serverPublicKey: serverPublicKey, binding: withPSK
        )
        XCTAssertEqual(decoded.privateKey, privateKey)
        XCTAssertEqual(decoded.preSharedKey, preSharedKey)

        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: preSharedKey,
            serverPublicKey: serverPublicKey, binding: try binding()
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: nil,
            serverPublicKey: serverPublicKey, binding: withPSK
        ))
    }

    func testTamperedStoredPrivateKeyOrPSKCannotBeReturned() throws {
        let expected = try binding(hasPreSharedKey: true)
        let record = try ImportedCredentialRecordPolicy.make(
            privateKey: privateKey, preSharedKey: preSharedKey,
            serverPublicKey: serverPublicKey, binding: expected
        )
        let tamperedPrivate = ImportedCredentialSecretRecord(
            source: record.source, generationID: record.generationID,
            serverPublicKey: record.serverPublicKey, clientPublicKey: record.clientPublicKey,
            privateKey: Data(repeating: 0x32, count: 32), preSharedKey: record.preSharedKey
        )
        let tamperedPSK = ImportedCredentialSecretRecord(
            source: record.source, generationID: record.generationID,
            serverPublicKey: record.serverPublicKey, clientPublicKey: record.clientPublicKey,
            privateKey: record.privateKey, preSharedKey: Data(repeating: 0, count: 32)
        )
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(
            tamperedPrivate, serverPublicKey: serverPublicKey, binding: expected
        ))
        XCTAssertThrowsError(try ImportedCredentialRecordPolicy.validate(
            tamperedPSK, serverPublicKey: serverPublicKey, binding: expected
        ))
    }
}
