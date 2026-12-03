import Foundation

/// Fresh isolated Rust codec. No utun, route, UDP connection, private key
/// accessor, active codec reuse, or activation API. Only the trusted
/// fenced custody owner may construct it. All operations are synchronous
/// and serialized; a retained reference is unusable after scope exit.
/// This is a local handshake probe, not transaction-bound live authority.
final class BoringTunRotationProbe {
    enum Failure: Error, Equatable { case invalidPhase, invalidHandshake, closed }
    private enum Phase { case initial, awaiting, terminal }
    private let lock = NSLock()
    private var codec: BoringTunCodec?
    private var phase = Phase.initial

    init(privateKey: Data, serverKey: String) throws {
        codec = try BoringTunCodec(privateKey: privateKey, serverKey: serverKey, presharedKey: nil)
    }

    func invalidate() {
        lock.lock(); defer { lock.unlock() }
        phase = .terminal
        codec = nil
    }

    func begin() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let codec else { throw Failure.closed }
        guard phase == .initial else { throw Failure.invalidPhase }
        phase = .terminal
        guard !codec.hasAuthenticatedHandshake,
              case .sendToNetwork(let packet) = try codec.forceHandshake(),
              packet.count == 148, packet.prefix(4) == Data([1, 0, 0, 0])
            else { throw Failure.invalidHandshake }
        phase = .awaiting
        return packet
    }

    /// Only a single exact response is accepted. A cookie or malformed
    /// response is terminal for this probe; no retry on the same handle.
    /// A returned keepalive must be sent by the future authenticated
    /// owner; success alone does not prove the server received it.
    func acceptResponse(_ response: Data) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        guard let codec else { throw Failure.closed }
        guard phase == .awaiting else { throw Failure.invalidPhase }
        phase = .terminal
        guard response.count == 92, response.prefix(4) == Data([2, 0, 0, 0]),
              !codec.hasAuthenticatedHandshake else { throw Failure.invalidHandshake }
        let action = try codec.decapsulate(response)
        guard codec.hasAuthenticatedHandshake else { throw Failure.invalidHandshake }
        switch action {
        case .done: return nil
        case .sendToNetwork(let packet):
            guard packet.count == 32, packet.prefix(4) == Data([4, 0, 0, 0])
                else { throw Failure.invalidHandshake }
            return packet
        case .writeIPv4, .writeIPv6: throw Failure.invalidHandshake
        }
    }
}
