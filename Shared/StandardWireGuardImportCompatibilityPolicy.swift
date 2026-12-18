import Foundation

/// Rejects valid wg-quick configurations whose semantics the current
/// PacketTunnel cannot faithfully represent. This is intentionally narrower
/// than the parser: parsing is syntax validation, not permission to install.
enum StandardWireGuardImportCompatibilityPolicy {
    enum Rejection: Error, Equatable {
        case peerCount
        case interfaceAddress
        case ipv6NotSupported
        case allowedIPs
        case mtuNotSupported
        case listenPortNotSupported
        case presharedKeyNotSupported
        case persistentKeepaliveNotSupported
    }

    /// Current native tunnel contract is fixed to 10.8.0.2/32 ->
    /// 10.8.0.0/24 with MTU 1420. IPv6 and DNS overrides are deliberately
    /// absent. DNS is parsed for a non-secret preview only and is never
    /// installed by this policy or the current split-tunnel settings builder.
    static func validate(_ configuration: StandardWireGuardConfiguration) throws {
        guard configuration.peers.count == 1 else {
            throw Rejection.peerCount
        }

        let addresses = configuration.interface.addresses
        guard !addresses.contains(where: { $0.contains(":") }) else {
            throw Rejection.ipv6NotSupported
        }
        guard addresses == [AgentConstants.clientAddress] else {
            throw Rejection.interfaceAddress
        }

        let peer = configuration.peers[0]
        guard !peer.allowedIPs.contains(where: { $0.contains(":") }) else {
            throw Rejection.ipv6NotSupported
        }
        guard peer.allowedIPs == RouteMode.split.allowedIPs else {
            throw Rejection.allowedIPs
        }

        // PacketTunnel currently always installs MTU 1420. An omitted MTU
        // inherits that value; any explicit different value would be lost.
        if let mtu = configuration.interface.mtu, mtu != 1420 {
            throw Rejection.mtuNotSupported
        }
        guard configuration.interface.listenPort == nil else {
            throw Rejection.listenPortNotSupported
        }
        // Imported PSK must not be silently replaced by the advanced-pairing
        // PSK selected by BoringTunTransport.
        guard peer.presharedKey == nil else {
            throw Rejection.presharedKeyNotSupported
        }
        // The current transport does not map wg-quick keepalive settings into
        // a per-peer runtime policy; reject rather than silently discard.
        guard peer.persistentKeepalive == nil else {
            throw Rejection.persistentKeepaliveNotSupported
        }
    }
}
