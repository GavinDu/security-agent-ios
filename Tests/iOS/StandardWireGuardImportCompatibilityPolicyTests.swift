import XCTest
@testable import AgentApp

final class StandardWireGuardImportCompatibilityPolicyTests: XCTestCase {
    private let privateKey = Data(repeating: 0x11, count: 32).base64EncodedString()
    private let publicKey = Data(repeating: 0x22, count: 32).base64EncodedString()
    private let psk = Data(repeating: 0x33, count: 32).base64EncodedString()

    private func configuration(
        address: String = "10.8.0.2/32",
        allowedIPs: String = "10.8.0.0/24",
        extraInterface: String = "",
        extraPeer: String = "",
        dns: String = ""
    ) throws -> StandardWireGuardConfiguration {
        let input = """
        [Interface]
        PrivateKey = \(privateKey)
        Address = \(address)
        \(dns)
        \(extraInterface)
        [Peer]
        PublicKey = \(publicKey)
        AllowedIPs = \(allowedIPs)
        Endpoint = home.example.org:51820
        \(extraPeer)
        """
        return try StandardWireGuardConfiguration.parse(input)
    }

    func testAcceptsOnlyTheCurrentlyRepresentableSplitProfile() throws {
        try StandardWireGuardImportCompatibilityPolicy.validate(configuration())
        try StandardWireGuardImportCompatibilityPolicy.validate(configuration(
            dns: "DNS = 1.1.1.1"
        ))
        try StandardWireGuardImportCompatibilityPolicy.validate(configuration(
            extraInterface: "MTU = 1420"
        ))
    }

    func testDNSIsPreviewOnlyAndDoesNotChangeCompatibilityDecision() throws {
        let parsed = try configuration(dns: "DNS = 10.8.0.1, 1.1.1.1")
        XCTAssertEqual(parsed.interface.dns, ["10.8.0.1", "1.1.1.1"])
        XCTAssertNoThrow(try StandardWireGuardImportCompatibilityPolicy.validate(parsed))
    }

    func testRejectsMultiplePeers() throws {
        let secondPeer = """
        
        [Peer]
        PublicKey = \(Data(repeating: 0x44, count: 32).base64EncodedString())
        AllowedIPs = 10.8.0.0/24
        Endpoint = other.example.org:51820
        """
        let input = """
        [Interface]
        PrivateKey = \(privateKey)
        Address = 10.8.0.2/32
        [Peer]
        PublicKey = \(publicKey)
        AllowedIPs = 10.8.0.0/24
        Endpoint = home.example.org:51820
        \(secondPeer)
        """
        let parsed = try StandardWireGuardConfiguration.parse(input)
        XCTAssertThrowsError(try StandardWireGuardImportCompatibilityPolicy.validate(parsed)) {
            XCTAssertEqual($0 as? StandardWireGuardImportCompatibilityPolicy.Rejection, .peerCount)
        }
    }

    func testRejectsDifferentOrBroadenedInterfaceAndRoutes() throws {
        let cases: [(String, StandardWireGuardImportCompatibilityPolicy.Rejection)] = [
            ("10.8.0.3/32", .interfaceAddress),
            ("10.8.0.2/32, 10.8.0.3/32", .interfaceAddress),
            ("fd86:ea04:1111::2/128", .ipv6NotSupported)
        ]
        for (address, expected) in cases {
            let parsed = try configuration(address: address)
            XCTAssertThrowsError(try StandardWireGuardImportCompatibilityPolicy.validate(parsed)) {
                XCTAssertEqual($0 as? StandardWireGuardImportCompatibilityPolicy.Rejection, expected)
            }
        }

        let routeCases: [(String, StandardWireGuardImportCompatibilityPolicy.Rejection)] = [
            ("10.8.0.0/25", .allowedIPs),
            ("10.8.0.0/24, 10.9.0.0/24", .allowedIPs),
            ("fd86:ea04:1111::/64", .ipv6NotSupported)
        ]
        for (routes, expected) in routeCases {
            let parsed = try configuration(allowedIPs: routes)
            XCTAssertThrowsError(try StandardWireGuardImportCompatibilityPolicy.validate(parsed)) {
                XCTAssertEqual($0 as? StandardWireGuardImportCompatibilityPolicy.Rejection, expected)
            }
        }
    }

    func testRejectsSettingsThatCurrentTransportWouldSilentlyDrop() throws {
        let cases: [(String, String, StandardWireGuardImportCompatibilityPolicy.Rejection)] = [
            ("MTU = 1280", "", .mtuNotSupported),
            ("ListenPort = 51821", "", .listenPortNotSupported),
            ("", "PresharedKey = \(psk)", .presharedKeyNotSupported),
            ("", "PersistentKeepalive = 25", .persistentKeepaliveNotSupported)
        ]
        for (interface, peer, expected) in cases {
            let parsed = try configuration(extraInterface: interface, extraPeer: peer)
            XCTAssertThrowsError(try StandardWireGuardImportCompatibilityPolicy.validate(parsed)) {
                XCTAssertEqual($0 as? StandardWireGuardImportCompatibilityPolicy.Rejection, expected)
            }
        }
    }
}
