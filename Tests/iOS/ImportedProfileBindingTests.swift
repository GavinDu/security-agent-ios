import Foundation
import XCTest
@testable import AgentApp

final class ImportedProfileBindingTests: XCTestCase {
    private let serverKey = Data(repeating: 0x2a, count: 32).base64EncodedString()
    private let clientKey = Data(repeating: 0x2b, count: 32).base64EncodedString()
    private let generation = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!

    private func profile(generationID: UUID? = nil, clientPublicKey: String? = nil,
                 hasPreSharedKey: Bool = false) -> ServerProfile {
        var value = ServerProfile(publicKey: serverKey, endpoint: "home.example.org:51820")
        value.importedCredentialBinding = ImportedCredentialBinding(
            generationID: generationID ?? generation,
            clientPublicKey: clientPublicKey ?? self.clientKey,
            hasPreSharedKey: hasPreSharedKey
        )
        return value
    }

    func testV5DigestIsDeterministicAndBindsGenerationPeerAndEndpoint() throws {
        let original = profile()
        let digest = try original.publicProfileDigest()
        XCTAssertEqual(digest, try profile().publicProfileDigest())
        XCTAssertEqual(Data(base64Encoded: digest)?.count, 32)
        XCTAssertEqual(digest, "esyB62FjkA3PtuzASa2G//LJx8o91A5sR63pRtGQBKw=")
        XCTAssertEqual(original.nativeBindingVersion, NativeProfileBindingPolicy.importedCredentialVersion)

        let changedGeneration = try profile(
            generationID: UUID(uuidString: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")!
        ).publicProfileDigest()
        let changedClient = try profile(
            clientPublicKey: Data(repeating: 0x2c, count: 32).base64EncodedString()
        ).publicProfileDigest()
        var changedEndpoint = profile()
        changedEndpoint = ServerProfile(publicKey: serverKey, endpoint: "other.example.org:51820")
        changedEndpoint.importedCredentialBinding = ImportedCredentialBinding(
            generationID: generation, clientPublicKey: clientKey
        )

        XCTAssertNotEqual(digest, changedGeneration)
        XCTAssertNotEqual(digest, changedClient)
        XCTAssertNotEqual(digest, try changedEndpoint.publicProfileDigest())
        XCTAssertNotEqual(digest, try profile(hasPreSharedKey: true).publicProfileDigest())
    }

    func testV5BindingIsPublicOnlyAndCannotBeMixedWithAdvancedEnrollmentOrPSK() throws {
        let imported = profile()
        let encoded = try JSONEncoder().encode(imported)
        let text = String(decoding: encoded, as: UTF8.self)
        XCTAssertFalse(text.contains("privateKey"))
        XCTAssertFalse(text.contains("presharedKey"))
        XCTAssertFalse(text.contains("requiredPSK"))

        var withPSK = imported
        withPSK.requiredPSK = PeerPSKRequirement(transactionID: UUID(), clientPublicKey: clientKey)
        XCTAssertThrowsError(try withPSK.validated())

        var withEnrollment = imported
        withEnrollment.enrollmentAddress = EnrollmentAddressBinding(
            serverPublicKey: serverKey,
            clientPublicKey: clientKey,
            requestID: UUID(),
            transactionID: UUID(),
            rosterEpoch: UUID(),
            revision: 1,
            slot: 2
        )
        XCTAssertThrowsError(try withEnrollment.validated())
    }

    func testZeroGenerationAndInvalidClientKeyReject() {
        let zeroGeneration = profile(
            generationID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
        )
        XCTAssertThrowsError(try zeroGeneration.validated())

        let invalidClient = profile(clientPublicKey: "not-a-wireguard-key")
        XCTAssertThrowsError(try invalidClient.validated())

        let reusedServerKey = profile(clientPublicKey: serverKey)
        XCTAssertThrowsError(try reusedServerKey.validated())
    }

    func testCredentialSourceSelectionIsExplicitAndNeverPresenceBasedFallback() {
        XCTAssertEqual(
            TunnelCredentialSourcePolicy.source(
                profileVersion: NativeProfileBindingPolicy.requiredVersion,
                hasImportedBinding: false
            ), .legacy
        )
        XCTAssertEqual(
            TunnelCredentialSourcePolicy.source(
                profileVersion: NativeProfileBindingPolicy.pskRequiredVersion,
                hasImportedBinding: false
            ), .legacy
        )
        XCTAssertEqual(
            TunnelCredentialSourcePolicy.source(
                profileVersion: NativeProfileBindingPolicy.importedCredentialVersion,
                hasImportedBinding: true
            ), .imported
        )
        XCTAssertNil(TunnelCredentialSourcePolicy.source(
            profileVersion: NativeProfileBindingPolicy.importedCredentialVersion,
            hasImportedBinding: false
        ))
        XCTAssertNil(TunnelCredentialSourcePolicy.source(
            profileVersion: NativeProfileBindingPolicy.requiredVersion,
            hasImportedBinding: true
        ))
        XCTAssertNil(TunnelCredentialSourcePolicy.source(
            profileVersion: NativeProfileBindingPolicy.addressBoundVersion,
            hasImportedBinding: false
        ))
        XCTAssertNil(TunnelCredentialSourcePolicy.source(
            profileVersion: 99, hasImportedBinding: true
        ))
    }

    func testV5MetadataAuthorizesOnlyExactV5DigestBinding() throws {
        let digest = try profile().publicProfileDigest()
        let metadata = NativeProfileBindingPolicy.metadata(
            for: digest, version: NativeProfileBindingPolicy.importedCredentialVersion
        )
        XCTAssertTrue(NativeProfileBindingPolicy.requiresImportedCredential(metadata: metadata))
        XCTAssertTrue(NativeProfileBindingPolicy.allowsStart(
            metadata: metadata,
            profileDigest: digest,
            expectedVersion: NativeProfileBindingPolicy.importedCredentialVersion
        ))
        XCTAssertFalse(NativeProfileBindingPolicy.allowsStart(
            metadata: metadata,
            profileDigest: digest,
            expectedVersion: NativeProfileBindingPolicy.addressBoundVersion
        ))
        XCTAssertFalse(NativeProfileBindingPolicy.allowsStart(
            metadata: metadata,
            profileDigest: digest,
            expectedVersion: 99
        ))
    }
}
