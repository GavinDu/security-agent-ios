import Foundation

/// Real pinned Rust C ABI; RFC 7748 public test vectors, never production keys.
@main
struct RotationProbeSmoke {
    static func hex(_ string: String) -> Data {
        var data = Data()
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            data.append(UInt8(string[index..<next], radix: 16)!)
            index = next
        }
        return data
    }

    static func main() throws {
        let alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        let alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        let bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        let bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        let probe = try BoringTunRotationProbe(privateKey: alice, serverKey: bobPublic.base64EncodedString())
        defer { probe.invalidate() }
        let peer = try BoringTunCodec(privateKey: bob, serverKey: alicePublic.base64EncodedString(), presharedKey: nil)
        let initiation = try probe.begin()
        guard case .sendToNetwork(let reply) = try peer.decapsulate(initiation) else {
            fatalError("missing real peer response")
        }
        if let confirmation = try probe.acceptResponse(reply) {
            _ = try peer.decapsulate(confirmation)
        }
        do {
            _ = try probe.acceptResponse(reply)
            fatalError("probe accepted replay")
        } catch BoringTunRotationProbe.Failure.invalidPhase {}
        probe.invalidate()
        do {
            _ = try probe.begin()
            fatalError("escaped probe remained usable")
        } catch BoringTunRotationProbe.Failure.closed {}

        let malformed = try BoringTunRotationProbe(privateKey: alice, serverKey: bobPublic.base64EncodedString())
        defer { malformed.invalidate() }
        _ = try malformed.begin()
        do {
            _ = try malformed.acceptResponse(Data(repeating: 0, count: 92))
            fatalError("invalid message accepted")
        } catch BoringTunRotationProbe.Failure.invalidHandshake {}
        do {
            _ = try malformed.acceptResponse(reply)
            fatalError("malformed attempt permitted retry")
        } catch BoringTunRotationProbe.Failure.invalidPhase {}
        print("Swift scoped candidate probe: pinned Rust handshake, replay, malformed and invalidation OK")
    }
}
