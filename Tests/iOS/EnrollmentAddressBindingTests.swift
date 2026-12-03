import Foundation
import CryptoKit
import XCTest
@testable import AgentApp

final class EnrollmentAddressBindingTests: XCTestCase {
    private func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }
    private func marker(slot: UInt8 = 3) -> EnrollmentAddressBinding {
        .init(serverPublicKey: key(42), clientPublicKey: key(7), requestID: UUID(),
            transactionID: UUID(), rosterEpoch: UUID(), revision: 2, slot: slot)
    }

    func testLegacyDigestsRemainExactAndV4NeverStarts() throws {
        let base = ServerProfile(publicKey: key(42), endpoint: "home.example.org:51820")
        // Independently encode the deployed public schemas without any V4 field.
        func digest(_ dictionary: [String: Any]) throws -> String {
            let data = try JSONSerialization.data(withJSONObject: dictionary, options: [.sortedKeys])
            return Data(SHA256.hash(data: data)).base64EncodedString()
        }
        let fields: [String: Any] = ["publicKey": base.publicKey, "endpoint": base.endpoint,
            "routeMode": "split", "onDemand": false]
        XCTAssertEqual(try base.publicProfileDigest(), try digest(fields))
        var psk = base
        let requirement = PeerPSKRequirement(transactionID: UUID(), clientPublicKey: key(7))
        psk.requiredPSK = requirement
        var v3 = fields
        v3["version"] = 3
        v3["requiredPSK"] = ["transactionID": requirement.transactionID.uuidString,
                             "clientPublicKey": requirement.clientPublicKey]
        XCTAssertEqual(try psk.publicProfileDigest(), try digest(v3))
        var bound = base
        bound.enrollmentAddress = marker()
        let boundDigest = try bound.publicProfileDigest()
        XCTAssertNotEqual(boundDigest, try base.publicProfileDigest())
        XCTAssertEqual(bound.nativeBindingVersion, 4)
        let decoded = try JSONDecoder().decode(ServerProfile.self, from: JSONEncoder().encode(bound))
        XCTAssertEqual(decoded, bound)
        XCTAssertEqual(try decoded.publicProfileDigest(), boundDigest)
        XCTAssertFalse(NativeProfileBindingPolicy.allowsStart(
            metadata: NativeProfileBindingPolicy.metadata(for: boundDigest, version: 4),
            profileDigest: boundDigest, expectedVersion: 4))
        XCTAssertFalse(NativeProfileBindingPolicy.allowsStart(
            metadata: NativeProfileBindingPolicy.metadata(for: boundDigest, version: 4),
            profileDigest: boundDigest))
    }

    func testMarkerValidationAndOrdinarySaveFailsClosed() throws {
        let base = ServerProfile(publicKey: key(42), endpoint: "home.example.org:51820")
        let binding = marker()
        for slot: UInt8 in [2, 3, 254] {
            var candidate = base
            candidate.enrollmentAddress = marker(slot: slot)
            XCTAssertNoThrow(try candidate.validated())
        }
        for slot: UInt8 in [0, 1, 255] {
            var candidate = base
            candidate.enrollmentAddress = marker(slot: slot)
            XCTAssertThrowsError(try candidate.validated())
        }
        var bound = base
        bound.enrollmentAddress = binding
        var full = bound; full.routeMode = .full
        var automatic = bound; automatic.onDemand = true
        var psk = bound; psk.requiredPSK = .init(transactionID: UUID(), clientPublicKey: key(7))
        for candidate in [full, automatic, psk] { XCTAssertThrowsError(try candidate.validated()) }
        let native = NativeProfileBindingPolicy.metadata(for: try bound.publicProfileDigest(), version: 4)
        XCTAssertFalse(EnrollmentAddressBinding.permitsOrdinarySave(prior: nil, inMemory: nil, candidate: nil, nativeMetadata: native))
        XCTAssertFalse(EnrollmentAddressBinding.permitsOrdinarySave(prior: binding, inMemory: nil, candidate: nil, nativeMetadata: nil))
        XCTAssertFalse(EnrollmentAddressBinding.permitsOrdinarySave(prior: nil, inMemory: binding, candidate: nil, nativeMetadata: nil))
        XCTAssertFalse(EnrollmentAddressBinding.permitsOrdinarySave(prior: nil, inMemory: nil, candidate: binding, nativeMetadata: nil))
        XCTAssertTrue(EnrollmentAddressBinding.permitsOrdinarySave(prior: nil, inMemory: nil, candidate: nil, nativeMetadata: nil))
    }
}
