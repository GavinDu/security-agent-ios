import XCTest
@testable import AgentApp

final class StandardWireGuardConfigurationTests: XCTestCase {
    private let privateKey = Data(repeating: 0x11, count: 32).base64EncodedString()
    private let publicKey = Data(repeating: 0x22, count: 32).base64EncodedString()
    private let psk = Data(repeating: 0x33, count: 32).base64EncodedString()

    private func configuration(
        interface: String? = nil,
        peer: String? = nil
    ) -> String {
        let interface = interface ?? """
        [Interface]
        PrivateKey = \(privateKey)
        Address = 10.8.0.2/32, fd86:ea04:1111::2/128
        DNS = 10.8.0.1, fd86:ea04:1111::1
        """
        let peer = peer ?? """
        [Peer]
        PublicKey = \(publicKey)
        AllowedIPs = 10.8.0.0/24, fd86:ea04:1111::/64
        Endpoint = home.example.org:51820
        """
        return interface + "\n" + peer + "\n"
    }

    func testParsesIPv4IPv6AndRoundTripsCanonicalConfiguration() throws {
        let parsed = try StandardWireGuardConfiguration.parse(configuration().replacingOccurrences(
            of: "PrivateKey = \(privateKey)", with: "PrivateKey = \(privateKey) # imported client key"
        ))
        XCTAssertEqual(parsed.interface.addresses, ["10.8.0.2/32", "fd86:ea04:1111::2/128"])
        XCTAssertEqual(parsed.interface.dns, ["10.8.0.1", "fd86:ea04:1111::1"])
        XCTAssertEqual(parsed.peers.count, 1)
        XCTAssertEqual(parsed.peers[0].allowedIPs, ["10.8.0.0/24", "fd86:ea04:1111::/64"])
        XCTAssertFalse(String(reflecting: parsed).contains(privateKey))
        XCTAssertFalse(String(reflecting: parsed.interface).contains(privateKey))
        XCTAssertFalse(String(reflecting: parsed.peers[0]).contains(publicKey))
        XCTAssertFalse(String(reflecting: parsed).contains(privateKey))
        XCTAssertEqual(try StandardWireGuardConfiguration.parse(parsed.serialized()), parsed)
    }

    func testOptionalPSKKeepaliveMTUAndListenPort() throws {
        let interface = """
        [Interface]
        PrivateKey = \(privateKey)
        Address = 10.8.0.2/32
        MTU = 1420
        ListenPort = 51821
        """
        let peer = """
        [Peer]
        PublicKey = \(publicKey)
        PresharedKey = \(psk)
        AllowedIPs = 10.8.0.0/24
        Endpoint = [2001:db8::1]:51820
        PersistentKeepalive = 25
        """
        let parsed = try StandardWireGuardConfiguration.parse(configuration(interface: interface, peer: peer))
        XCTAssertEqual(parsed.interface.mtu, 1420)
        XCTAssertEqual(parsed.interface.listenPort, 51821)
        XCTAssertEqual(parsed.peers[0].presharedKey, psk)
        XCTAssertFalse(String(reflecting: parsed.peers[0]).contains(psk))
        XCTAssertEqual(parsed.peers[0].persistentKeepalive, 25)
        XCTAssertEqual(parsed.peers[0].endpoint.serialized, "[2001:db8::1]:51820")
    }

    func testRejectsDuplicateKeysSectionsAndPeers() {
        let duplicateKey = configuration().replacingOccurrences(
            of: "PrivateKey = \(privateKey)",
            with: "PrivateKey = \(privateKey)\nPrivateKey = \(privateKey)"
        )
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(duplicateKey))

        let duplicateInterface = configuration().replacingOccurrences(
            of: "[Peer]", with: "[Interface]\nPrivateKey = \(privateKey)\nAddress = 10.8.0.2/32\n[Peer]"
        )
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(duplicateInterface))

        let duplicatePeer = configuration() + """
        [Peer]
        PublicKey = \(publicKey)
        AllowedIPs = 10.9.0.0/24
        Endpoint = other.example.org:51820
        """
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(duplicatePeer))

        let duplicatePeerKey = configuration().replacingOccurrences(
            of: "PublicKey = \(publicKey)",
            with: "PublicKey = \(publicKey)\\nPublicKey = \(publicKey)"
        )
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(duplicatePeerKey))
    }

    func testRejectsMalformedUnsupportedAndUnicodeInput() {
        for input in [
            "[Unknown]\nPrivateKey = \(privateKey)",
            "[Interface\nPrivateKey = \(privateKey)",
            "PrivateKey = \(privateKey)",
            configuration().replacingOccurrences(of: "Endpoint =", with: "Unsupported ="),
            configuration().replacingOccurrences(of: "Address =", with: "Address =").replacingOccurrences(of: "DNS = 10.8.0.1", with: "DNS = not-an-ip"),
            configuration(interface: "[Interface]\\nPrivateKey = \(privateKey)\\nAddress = 10.8.0.2/32\\nTable = off"),
            configuration().replacingOccurrences(of: "10.8.0.2/32", with: "１０.８.０.２/３２")
        ] {
            XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(input))
        }
    }

    func testRejectsBadZeroAndNonCanonicalKeys() {
        let zero = Data(repeating: 0, count: 32).base64EncodedString()
        let badKeys = [
            "not-base64",
            Data(repeating: 1, count: 31).base64EncodedString(),
            zero,
            Data(repeating: 0xfb, count: 32).base64EncodedString().replacingOccurrences(of: "+", with: "-")
        ]
        for key in badKeys {
            let input = configuration().replacingOccurrences(of: privateKey, with: key)
            XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(input))
        }
    }

    func testRejectsInvalidPrefixesPortsAndBroadRoutes() {
        let invalidAddress = configuration().replacingOccurrences(of: "10.8.0.2/32", with: "10.8.0.2/33")
        let broadInterfaceAddress = configuration().replacingOccurrences(of: "10.8.0.2/32", with: "10.0.0.2/8")
        let publicInterfaceAddress = configuration().replacingOccurrences(of: "10.8.0.2/32", with: "8.8.8.8/32")
        let invalidPort = configuration().replacingOccurrences(of: "51820", with: "0")
        let defaultRoute = configuration().replacingOccurrences(of: "10.8.0.0/24", with: "0.0.0.0/0")
        let broadPrivateRoute = configuration().replacingOccurrences(of: "10.8.0.0/24", with: "10.0.0.0/8")
        let publicRoute = configuration().replacingOccurrences(of: "10.8.0.0/24", with: "8.8.8.0/24")
        let malformedNumericEndpoint = configuration().replacingOccurrences(of: "home.example.org", with: "999.999.999.999")
        for input in [invalidAddress, broadInterfaceAddress, publicInterfaceAddress, invalidPort, defaultRoute, broadPrivateRoute, publicRoute, malformedNumericEndpoint] {
            XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(input))
        }
    }

    func testRejectsPayloadAndLineLimitsWithoutEchoingSecrets() {
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(String(repeating: "x", count: 16 * 1024 + 1)))
        let manyLines = String(repeating: "# comment\n", count: 129)
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(manyLines))
        let parsed = try? StandardWireGuardConfiguration.parse(configuration())
        XCTAssertFalse(parsed?.description.contains(privateKey) ?? true)
        XCTAssertFalse(String(describing: StandardWireGuardConfiguration.ParseError.invalidValue).contains(privateKey))
    }

    func testRejectsMoreThanSupportedPeerCount() {
        var input = """
        [Interface]
        PrivateKey = \(privateKey)
        Address = 10.8.0.2/32
        """
        for index in 0..<9 {
            let key = Data(repeating: UInt8(index + 1), count: 32).base64EncodedString()
            input += """
            
            [Peer]
            PublicKey = \(key)
            AllowedIPs = 10.8.\(index).0/24
            Endpoint = peer\(index).example.org:51820
            """
        }
        XCTAssertThrowsError(try StandardWireGuardConfiguration.parse(input))
    }
}
