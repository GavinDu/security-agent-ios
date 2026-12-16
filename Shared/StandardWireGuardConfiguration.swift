import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// A deliberately bounded subset of wg-quick configuration suitable for a single
/// client profile. It is Foundation-only and never emits secret-bearing errors.
struct StandardWireGuardConfiguration: Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    static let maximumPayloadBytes = 16 * 1024
    static let maximumLines = 128
    static let maximumPeers = 8

    struct Interface: Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        var description: String { "WireGuardInterface(keyMaterial: <redacted>, addressCount: \(addresses.count), dnsCount: \(dns.count))" }
        var debugDescription: String { description }
        var customMirror: Mirror {
            let children: [(label: String?, value: Any)] = [
                ("keyMaterial", "<redacted>"),
                ("addressCount", addresses.count),
                ("dnsCount", dns.count)
            ]
            return Mirror(self, children: children)
        }
        let privateKey: String
        let addresses: [String]
        let dns: [String]
        let mtu: Int?
        let listenPort: Int?
    }

    struct Endpoint: Equatable {
        let host: String
        let port: Int
        let isIPv6: Bool

        var serialized: String {
            "\(isIPv6 ? "[\(host)]" : host):\(port)"
        }
    }

    struct Peer: Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        var description: String { "WireGuardPeer(keyMaterial: <redacted>, allowedIPCount: \(allowedIPs.count), endpoint: \(endpoint.serialized))" }
        var debugDescription: String { description }
        var customMirror: Mirror {
            let children: [(label: String?, value: Any)] = [
                ("keyMaterial", "<redacted>"),
                ("allowedIPCount", allowedIPs.count),
                ("endpoint", endpoint.serialized)
            ]
            return Mirror(self, children: children)
        }
        let publicKey: String
        let presharedKey: String?
        let allowedIPs: [String]
        let endpoint: Endpoint
        let persistentKeepalive: Int?
    }

    let interface: Interface
    let peers: [Peer]

    /// Intentionally excludes all key material and raw input.
    var description: String {
        "StandardWireGuardConfiguration(interface: <redacted>, peers: \(peers.count))"
    }
    var debugDescription: String { description }
    var customMirror: Mirror {
        let children: [(label: String?, value: Any)] = [
            ("interface", "<redacted>"),
            ("peerCount", peers.count)
        ]
        return Mirror(self, children: children)
    }

    func serialized() -> String {
        var lines = [
            "[Interface]",
            "PrivateKey = \(interface.privateKey)",
            "Address = \(interface.addresses.joined(separator: ", "))"
        ]
        if !interface.dns.isEmpty {
            lines.append("DNS = \(interface.dns.joined(separator: ", "))")
        }
        if let mtu = interface.mtu { lines.append("MTU = \(mtu)") }
        if let listenPort = interface.listenPort { lines.append("ListenPort = \(listenPort)") }

        for peer in peers {
            lines.append("")
            lines.append("[Peer]")
            lines.append("PublicKey = \(peer.publicKey)")
            if let presharedKey = peer.presharedKey {
                lines.append("PresharedKey = \(presharedKey)")
            }
            lines.append("AllowedIPs = \(peer.allowedIPs.joined(separator: ", "))")
            lines.append("Endpoint = \(peer.endpoint.serialized)")
            if let keepalive = peer.persistentKeepalive {
                lines.append("PersistentKeepalive = \(keepalive)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    enum ParseError: Error, Equatable {
        case payloadTooLarge
        case tooManyLines
        case nonASCIIInput
        case malformedSection
        case unsupportedSection
        case duplicateInterface
        case missingInterface
        case missingPeer
        case peerLimitExceeded
        case keyOutsideSection
        case malformedAssignment
        case duplicateKey
        case unsupportedKey
        case missingRequiredValue
        case invalidValue
        case duplicatePeer
        case unsafeRoute
    }

    static func parse(_ text: String) throws -> StandardWireGuardConfiguration {
        guard text.utf8.count <= maximumPayloadBytes else { throw ParseError.payloadTooLarge }
        guard text.unicodeScalars.allSatisfy({
            $0.value == 9 || $0.value == 10 || $0.value == 13 || (32...126).contains($0.value)
        }) else {
            throw ParseError.nonASCIIInput
        }

        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count <= maximumLines else { throw ParseError.tooManyLines }

        enum Section { case interface, peer }
        var current: Section?
        var interfaceValues: [String: String]?
        var peerValues: [[String: String]] = []

        for rawLine in lines {
            var line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: " \t\r"))
            // Strip wg-quick inline comments only when # follows whitespace.
            if let marker = line.firstIndex(of: "#"), marker > line.startIndex,
               line[line.index(before: marker)].isWhitespace {
                line = String(line[..<marker]).trimmingCharacters(in: CharacterSet(charactersIn: " \t\r"))
            }
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            if line.hasPrefix("[") || line.hasSuffix("]") {
                guard line.first == "[", line.last == "]",
                      line.dropFirst().dropLast().contains("[") == false,
                      line.dropFirst().dropLast().contains("]") == false else {
                    throw ParseError.malformedSection
                }
                let name = String(line.dropFirst().dropLast())
                if name == "Interface" {
                    guard interfaceValues == nil, peerValues.isEmpty else {
                        throw ParseError.duplicateInterface
                    }
                    interfaceValues = [:]
                    current = .interface
                } else if name == "Peer" {
                    guard interfaceValues != nil else { throw ParseError.malformedSection }
                    guard peerValues.count < maximumPeers else { throw ParseError.peerLimitExceeded }
                    peerValues.append([:])
                    current = .peer
                } else {
                    throw ParseError.unsupportedSection
                }
                continue
            }

            guard let current else { throw ParseError.keyOutsideSection }
            let pair = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { throw ParseError.malformedAssignment }
            let key = pair[0].trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            let value = pair[1].trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            guard !key.isEmpty, !value.isEmpty,
                  key.utf8.allSatisfy({ ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) }) else {
                throw ParseError.malformedAssignment
            }

            switch current {
            case .interface:
                guard let allowed = interfaceKeys[key] else { throw ParseError.unsupportedKey }
                guard allowed else { throw ParseError.unsupportedKey }
                guard interfaceValues?[key] == nil else { throw ParseError.duplicateKey }
                interfaceValues?[key] = value
            case .peer:
                guard let allowed = peerKeys[key], allowed else { throw ParseError.unsupportedKey }
                guard peerValues[peerValues.count - 1][key] == nil else { throw ParseError.duplicateKey }
                peerValues[peerValues.count - 1][key] = value
            }
        }

        guard let rawInterface = interfaceValues else { throw ParseError.missingInterface }
        guard !peerValues.isEmpty else { throw ParseError.missingPeer }

        let privateKey = try required("PrivateKey", in: rawInterface)
        try validateKey(privateKey)
        let addresses = try commaValues(required("Address", in: rawInterface))
        for address in addresses {
            guard let parsedAddress = parseCIDR(address) else { throw ParseError.invalidValue }
            guard isApprovedPrivateRoute(parsedAddress) else { throw ParseError.unsafeRoute }
        }

        let dns: [String]
        if let rawDNS = rawInterface["DNS"] {
            dns = try commaValues(rawDNS)
            for address in dns {
                guard parseIPAddress(address) != nil else { throw ParseError.invalidValue }
            }
        } else {
            dns = []
        }

        let mtu = try optionalInteger("MTU", in: rawInterface, range: 576...9000)
        let listenPort = try optionalInteger("ListenPort", in: rawInterface, range: 1...65535)
        let interface = Interface(
            privateKey: privateKey,
            addresses: addresses,
            dns: dns,
            mtu: mtu,
            listenPort: listenPort
        )

        var peers: [Peer] = []
        var peerKeys = Set<String>()
        for rawPeer in peerValues {
            let publicKey = try required("PublicKey", in: rawPeer)
            try validateKey(publicKey)
            guard peerKeys.insert(publicKey).inserted else { throw ParseError.duplicatePeer }

            let presharedKey = rawPeer["PresharedKey"]
            if let presharedKey { try validateKey(presharedKey) }

            let allowedIPs = try commaValues(required("AllowedIPs", in: rawPeer))
            for route in allowedIPs {
                guard let parsed = parseCIDR(route) else { throw ParseError.invalidValue }
                guard isApprovedPrivateRoute(parsed) else { throw ParseError.unsafeRoute }
            }

            let endpoint = try parseEndpoint(required("Endpoint", in: rawPeer))
            let keepalive = try optionalInteger("PersistentKeepalive", in: rawPeer, range: 0...65535)
            peers.append(Peer(
                publicKey: publicKey,
                presharedKey: presharedKey,
                allowedIPs: allowedIPs,
                endpoint: endpoint,
                persistentKeepalive: keepalive
            ))
        }

        return StandardWireGuardConfiguration(interface: interface, peers: peers)
    }

    private static let interfaceKeys: [String: Bool] = [
        "PrivateKey": true, "Address": true, "DNS": true, "MTU": true, "ListenPort": true
    ]
    private static let peerKeys: [String: Bool] = [
        "PublicKey": true, "PresharedKey": true, "AllowedIPs": true,
        "Endpoint": true, "PersistentKeepalive": true
    ]

    private static func required(_ key: String, in values: [String: String]) throws -> String {
        guard let value = values[key] else { throw ParseError.missingRequiredValue }
        return value
    }

    private static func commaValues(_ value: String) throws -> [String] {
        let values = value.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: " \t")) }
        guard !values.isEmpty, values.allSatisfy({ !$0.isEmpty }) else {
            throw ParseError.invalidValue
        }
        return values
    }

    private static func optionalInteger(
        _ key: String, in values: [String: String], range: ClosedRange<Int>
    ) throws -> Int? {
        guard let raw = values[key] else { return nil }
        guard raw.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
              let value = Int(raw), range.contains(value) else {
            throw ParseError.invalidValue
        }
        return value
    }

    private static func validateKey(_ value: String) throws {
        guard let data = Data(base64Encoded: value),
              data.count == 32,
              data.base64EncodedString() == value,
              data.contains(where: { $0 != 0 }) else {
            throw ParseError.invalidValue
        }
    }

    private static func parseIPAddress(_ value: String) -> (family: Int, bytes: [UInt8])? {
        var ipv4 = in_addr()
        if value.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            let bytes = withUnsafeBytes(of: &ipv4) { Array($0) }
            return (4, bytes)
        }
        var ipv6 = in6_addr()
        if value.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            let bytes = withUnsafeBytes(of: &ipv6) { Array($0) }
            return (6, bytes)
        }
        return nil
    }

    private static func parseCIDR(
        _ value: String
    ) -> (family: Int, bytes: [UInt8], prefix: Int)? {
        let parts = value.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2,
              parts[1].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
              let prefix = Int(parts[1]),
              let address = parseIPAddress(String(parts[0])) else { return nil }
        let maximum = address.family == 4 ? 32 : 128
        guard (0...maximum).contains(prefix) else { return nil }
        return (address.family, address.bytes, prefix)
    }

    private static func isApprovedPrivateRoute(
        _ route: (family: Int, bytes: [UInt8], prefix: Int)
    ) -> Bool {
        if route.family == 4, route.bytes.count == 4 {
            let first = Int(route.bytes[0])
            let second = Int(route.bytes[1])
            let isPrivate = first == 10 || (first == 172 && (16...31).contains(second))
                || (first == 192 && second == 168)
            return isPrivate && route.prefix >= 16
        }
        if route.family == 6, route.bytes.count == 16 {
            let isUniqueLocal = (route.bytes[0] & 0xfe) == 0xfc
            return isUniqueLocal && route.prefix >= 48
        }
        return false
    }

    private static func parseEndpoint(_ value: String) throws -> Endpoint {
        let host: String
        let portText: String
        let isIPv6: Bool

        if value.first == "[" {
            guard let close = value.firstIndex(of: "]"),
                  value.index(after: close) < value.endIndex,
                  value[value.index(after: close)] == ":" else {
                throw ParseError.invalidValue
            }
            host = String(value[value.index(after: value.startIndex)..<close])
            portText = String(value[value.index(close, offsetBy: 2)...])
            guard parseIPAddress(host)?.family == 6 else { throw ParseError.invalidValue }
            isIPv6 = true
        } else {
            let parts = value.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw ParseError.invalidValue }
            host = String(parts[0])
            portText = String(parts[1])
            guard !host.isEmpty, parseIPAddress(host)?.family != 6,
                  isValidHostnameOrIPv4(host) else { throw ParseError.invalidValue }
            isIPv6 = false
        }

        guard portText.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
              let port = Int(portText), (1...65535).contains(port) else {
            throw ParseError.invalidValue
        }
        return Endpoint(host: isIPv6 ? host.lowercased() : host.lowercased(), port: port, isIPv6: isIPv6)
    }

    private static func isValidHostnameOrIPv4(_ host: String) -> Bool {
        if parseIPAddress(host)?.family == 4 { return true }
        guard host.utf8.count <= 253, !host.isEmpty else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        if labels.count > 1 && labels.allSatisfy({ $0.utf8.allSatisfy { $0 >= 48 && $0 <= 57 } }) {
            return false
        }
        return labels.allSatisfy { label in
            guard !label.isEmpty, label.utf8.count <= 63,
                  label.first != "-", label.last != "-" else { return false }
            return label.utf8.allSatisfy {
                ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90)
                    || ($0 >= 97 && $0 <= 122) || $0 == 45
            }
        }
    }
}
