import XCTest
@testable import AgentApp

final class PairingTests: XCTestCase {
    private let validKey = Data(repeating: 0x2a, count: 32).base64EncodedString()

    func testFingerprintConfirmationBindsExactPublicProfile() {
        let original = ServerProfile(
            publicKey: validKey, endpoint: "home.example.org:51820"
        )
        var gate = PairingConfirmationGate<ServerProfile>()
        XCTAssertFalse(gate.permitsSave(original))
        gate.setConfirmed(true, for: nil)
        XCTAssertFalse(gate.permitsSave(original))
        gate.setConfirmed(true, for: original)
        XCTAssertTrue(gate.permitsSave(original))
        XCTAssertFalse(gate.permitsSave(nil))

        let differentKey = ServerProfile(
            publicKey: Data(repeating: 0x2b, count: 32).base64EncodedString(),
            endpoint: original.endpoint
        )
        let differentEndpoint = ServerProfile(
            publicKey: original.publicKey, endpoint: "another.example.org:51820"
        )
        var differentMode = original
        differentMode.routeMode = .full
        var differentOnDemand = original
        differentOnDemand.onDemand = true
        for changed in [differentKey, differentEndpoint, differentMode, differentOnDemand] {
            XCTAssertFalse(gate.permitsSave(changed), "Old confirmation trusted modified profile")
        }
        gate.setConfirmed(true, for: differentKey)
        XCTAssertTrue(gate.permitsSave(differentKey))
        XCTAssertFalse(gate.permitsSave(original))
        gate.setConfirmed(false, for: differentKey)
        XCTAssertFalse(gate.permitsSave(differentKey))
        gate.setConfirmed(true, for: original)
        gate.reset()
        XCTAssertFalse(gate.permitsSave(original))
    }

    func testRoundTripPairingQRCode() throws {
        let encoded = try PairingQRCode(
            kind: .mac, publicKey: validKey, endpoint: "home.example.org:51820"
        ).encodedText()
        let decoded = try PairingQRCode.decodeMac(encoded)
        XCTAssertEqual(decoded.publicKey, validKey)
        XCTAssertEqual(decoded.endpoint, "home.example.org:51820")
        XCTAssertEqual(decoded.routeMode, .split)
    }

    func testCameraFrameRequiresExactlyOneBoundedMacQrPayload() throws {
        let encoded = try PairingQRCode(
            kind: .mac, publicKey: validKey, endpoint: "home.example.org:51820"
        ).encodedText()
        XCTAssertEqual(MacPairingQRInputPolicy.singleCameraPayload(from: [encoded]), encoded)
        XCTAssertNil(MacPairingQRInputPolicy.singleCameraPayload(from: []))
        XCTAssertNil(MacPairingQRInputPolicy.singleCameraPayload(from: [encoded, encoded]))
        XCTAssertNil(MacPairingQRInputPolicy.singleCameraPayload(from: [encoded, "other"]))
        XCTAssertNil(MacPairingQRInputPolicy.singleCameraPayload(from: [""]))
        XCTAssertNil(MacPairingQRInputPolicy.singleCameraPayload(
            from: [String(repeating: "x", count: MacPairingQRInputPolicy.maxPayloadBytes + 1)]
        ))
    }

    func testRejectsPhoneQRCodeForMacPairing() throws {
        let payload = try PairingQRCode(kind: .iphone, publicKey: validKey).encodedText()
        XCTAssertThrowsError(try PairingQRCode.decodeMac(payload))
    }

    func testRejectsInvalidKeyAndEndpoint() {
        XCTAssertThrowsError(try ServerProfile(publicKey: "bad", endpoint: "host:51820").validated())
        XCTAssertThrowsError(try ServerProfile(publicKey: validKey, endpoint: "not-an-endpoint").validated())
        XCTAssertThrowsError(try ServerProfile(publicKey: validKey, endpoint: "host:0").validated())
    }

    func testSplitProfileRejectsLiteralUnderlayEndpointInsideItsOwnRoute() {
        for endpoint in ["10.8.0.0:51820", "10.8.0.1:51820",
                         "10.8.0.2:51820", "10.8.0.255:51820"] {
            XCTAssertThrowsError(
                try ServerProfile(publicKey: validKey, endpoint: endpoint).validated(),
                "Accepted self-routed UDP endpoint: \(endpoint)"
            )
        }
        XCTAssertNoThrow(
            try ServerProfile(publicKey: validKey, endpoint: "10.8.1.1:51820").validated()
        )
        XCTAssertNoThrow(
            try ServerProfile(publicKey: validKey, endpoint: "192.168.1.20:51820").validated()
        )
    }

    func testRoutingPolicies() {
        XCTAssertEqual(RouteMode.split.allowedIPs, ["10.8.0.0/24"])
        XCTAssertEqual(RouteMode.full.allowedIPs, ["0.0.0.0/0", "::/0"])
    }

    func testFingerprintIsStableAndChangesForAnotherMacKey() throws {
        let profile = ServerProfile(publicKey: validKey, endpoint: "home.example.org:51820")
        XCTAssertEqual(try profile.publicKeyFingerprint(),
                       "544E62CE-E8033709-E389E5B2-755343D0-D0FA8C48-50215CFB-6331717E-80D1AEA3")
        let anotherKey = Data(repeating: 0x2b, count: 32).base64EncodedString()
        let otherProfile = ServerProfile(publicKey: anotherKey, endpoint: "home.example.org:51820")
        XCTAssertNotEqual(try profile.publicKeyFingerprint(), try otherProfile.publicKeyFingerprint())
    }

    func testRejectsUnsupportedQrVersionAndMalformedJson() throws {
        let encoded = try PairingQRCode(
            kind: .mac, publicKey: validKey, endpoint: "home.example.org:51820"
        ).encodedText()
        XCTAssertThrowsError(try PairingQRCode.decodeMac(encoded.replacingOccurrences(
            of: "\"version\":1", with: "\"version\":999"
        )))
        XCTAssertThrowsError(try PairingQRCode.decodeMac("not json"))
    }
    func testRejectsNoncanonicalOrZeroServerKeyBeforeSharedProfileStorage() throws {
        let endpoint = "home.example.org:51820"
        XCTAssertNoThrow(try ServerProfile(publicKey: validKey, endpoint: endpoint).validated())
        let invalid = [
            Data(repeating: 0, count: 32).base64EncodedString(),
            Data(repeating: 2, count: 31).base64EncodedString(),
            Data(repeating: 2, count: 33).base64EncodedString(),
            validKey + "\n", " " + validKey, validKey + " "
        ]
        // Verify URL-safe Base64 characters are rejected even when length is 44.
        let withPlusSlash = Data(repeating: 0xFB, count: 32).base64EncodedString()
        XCTAssertTrue(withPlusSlash.contains("+") && withPlusSlash.contains("/"))
        XCTAssertNoThrow(
            try ServerProfile(publicKey: withPlusSlash, endpoint: endpoint).validated()
        )
        for key in [
            withPlusSlash.replacingOccurrences(of: "+", with: "-"),
            withPlusSlash.replacingOccurrences(of: "/", with: "_")
        ] {
            XCTAssertThrowsError(
                try ServerProfile(publicKey: key, endpoint: endpoint).validated()
            )
        }
        for key in invalid {
            let profile = ServerProfile(publicKey: key, endpoint: endpoint)
            XCTAssertThrowsError(try profile.validated(), "Accepted invalid key")
            XCTAssertThrowsError(try profile.publicProfileDigest(), "Hashed invalid key")
        }
    }


    func testBothDevicesUseSameFullCanonicalFingerprint() throws {
        let expected = "544E62CE-E8033709-E389E5B2-755343D0-D0FA8C48-50215CFB-6331717E-80D1AEA3"
        XCTAssertEqual(try WireGuardPublicFingerprint.display(for: validKey), expected)
        XCTAssertEqual(try ServerProfile(publicKey: validKey, endpoint: "home.example.org:51820")
            .publicKeyFingerprint(), expected)
        for bad in ["", validKey + " ", Data(repeating: 0, count: 32).base64EncodedString()] {
            XCTAssertThrowsError(try WireGuardPublicFingerprint.display(for: bad))
        }
    }

    func testMacPeerCopyConfirmationBindsBothIdentitiesAndEndpoint() {
        let client = Data(repeating: 7, count: 32).base64EncodedString()
        let generation = UUID()
        let original = MacPeerConfirmationContext(serverPublicKey: validKey,
            endpoint: "home.example.org:51820", clientPublicKey: client, generation: generation)
        var gate = PairingConfirmationGate<MacPeerConfirmationContext>()
        XCTAssertFalse(gate.permitsSave(original))
        gate.setConfirmed(true, for: original)
        XCTAssertTrue(gate.permitsSave(original))
        XCTAssertFalse(gate.permitsSave(nil))
        for changed in [
            MacPeerConfirmationContext(serverPublicKey: client, endpoint: original.endpoint, clientPublicKey: client, generation: generation),
            MacPeerConfirmationContext(serverPublicKey: validKey, endpoint: "other.example.org:51820", clientPublicKey: client, generation: generation),
            MacPeerConfirmationContext(serverPublicKey: validKey, endpoint: original.endpoint, clientPublicKey: validKey, generation: generation)
        ] {
            XCTAssertFalse(gate.permitsSave(changed))
        }
        let sameValuesAfterEdit = MacPeerConfirmationContext(serverPublicKey: original.serverPublicKey,
            endpoint: original.endpoint, clientPublicKey: original.clientPublicKey, generation: UUID())
        XCTAssertFalse(gate.permitsSave(sameValuesAfterEdit))
        gate.reset()
        XCTAssertFalse(gate.permitsSave(original), "Returning to an earlier value must require fresh confirmation")
    }
}
