import Foundation
import CryptoKit

@main
struct PeerPSKConfidentialEnvelopeSmoke {
    static func main() async throws {
        let server = Data(repeating: 42, count: 32).base64EncodedString()
        let requirement = PeerPSKRequirement(transactionID: UUID(),
            clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString())
        let context = PeerPSKConfidentialEnvelope.Context(serverPublicKey: server,
            requirement: requirement, challenge: Data(repeating: 9, count: 32))
        let exporter = SymmetricKey(size: .bits256)
        let sender = try PeerPSKConfidentialEnvelope(role: .issuer, context: context, authenticatedExporter: exporter)
        let recipient = try PeerPSKConfidentialEnvelope(role: .recipient, context: context, authenticatedExporter: exporter)
        let secret = Data(repeating: 8, count: 32)
        let wire = try await sender.seal(secret)
        precondition(wire.count == 60)
        let receipt = try await recipient.openAndStage(wire) { server, marker, value in
            precondition(value == secret)
            // Exercise the real local stage policy with an in-memory store,
            // not a signed Keychain or remote owner.
            var stored: Data?
            return try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server, requirement: marker,
                secret: value, verifyLocalState: {}, readStage: { stored },
                insertIfAbsent: { stored = $0 })
        }
        precondition(receipt.requirement == requirement)
        do {
            _ = try await recipient.openAndStage(wire) { _, _, _ in preconditionFailure("replay staged") }
            preconditionFailure("replay accepted")
        } catch PeerPSKConfidentialEnvelope.Failure.spent {}
        var damaged = wire
        damaged[damaged.startIndex] ^= 1
        let wrong = try PeerPSKConfidentialEnvelope(role: .recipient, context: context, authenticatedExporter: exporter)
        do {
            _ = try await wrong.openAndStage(damaged) { _, _, _ in preconditionFailure("tamper staged") }
            preconditionFailure("tamper accepted")
        } catch PeerPSKConfidentialEnvelope.Failure.invalidEnvelope {}
        print("Confidential PSK envelope and exact staging smoke passed")
    }
}
