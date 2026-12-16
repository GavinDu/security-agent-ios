import Foundation

@main
struct StandardWireGuardConfigurationSmoke {
    static func main() throws {
        let privateKey = Data(repeating: 0x11, count: 32).base64EncodedString()
        let publicKey = Data(repeating: 0x22, count: 32).base64EncodedString()
        let psk = Data(repeating: 0x33, count: 32).base64EncodedString()
        let valid = """
        [Interface]
        PrivateKey = \(privateKey)
        Address = 10.8.0.2/32, fd86:ea04:1111::2/128
        DNS = 10.8.0.1
        MTU = 1420

        [Peer]
        PublicKey = \(publicKey)
        PresharedKey = \(psk)
        AllowedIPs = 10.8.0.0/24, fd86:ea04:1111::/64
        Endpoint = [2001:db8::1]:51820
        PersistentKeepalive = 25
        """
        let parsed = try StandardWireGuardConfiguration.parse(valid)
        precondition(parsed.peers.count == 1)
        precondition(parsed.peers[0].endpoint.serialized == "[2001:db8::1]:51820")
        let roundTrip = try StandardWireGuardConfiguration.parse(parsed.serialized())
        precondition(roundTrip == parsed)

        let broad = valid.replacingOccurrences(of: "10.8.0.0/24", with: "0.0.0.0/0")
        do {
            _ = try StandardWireGuardConfiguration.parse(broad)
            fatalError("default route accepted")
        } catch StandardWireGuardConfiguration.ParseError.unsafeRoute {
            // Expected fail-closed route rejection.
        }
        print("standard WireGuard parser smoke tests passed")
    }
}
