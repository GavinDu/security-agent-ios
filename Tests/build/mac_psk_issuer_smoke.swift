import Foundation
import CryptoKit

@main
struct MacPSKIssuerSmoke {
    // All calls serialized by the test; no concurrent readers/writers.
    final class Storage: @unchecked Sendable {
        var bytes: Data?
        var inserts = 0
        var owner = true
        enum Fault: Error { case lost, interrupted }
        func verify() throws { if !owner { throw Fault.lost } }
        func insert(_ value: Data) throws {
            guard bytes == nil else { throw PeerPSKBindingPolicy.StageError.alreadyStaged }
            inserts += 1
            bytes = value
        }
    }

    static func main() async throws {
        let context = PeerPSKConfidentialEnvelope.Context(
            serverPublicKey: Data(repeating: 42, count: 32).base64EncodedString(),
            requirement: .init(transactionID: UUID(), clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString()),
            challenge: Data(repeating: 9, count: 32))
        let exporter = SymmetricKey(size: .bits256)
        let storage = Storage()
        func make(_ store: Storage) throws -> MacPSKIssuerSession {
            try MacPSKIssuerSession(context: context, authenticatedExporter: exporter,
                verifyOwner: { try store.verify() }, readStage: { store.bytes },
                insertIfAbsent: { try store.insert($0) })
        }
        func acknowledgment(_ wire: Data) async throws -> Data {
            let recipient = try PeerPSKConfidentialEnvelope(role: .recipient, context: context,
                authenticatedExporter: exporter)
            let local = Storage()
            let result = try await recipient.openAndStageConfirmed(wire) { server, requirement, secret in
                try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server, requirement: requirement,
                    secret: secret, mode: .freshEnvelope, verifyLocalState: {}, readStage: { local.bytes },
                    insertIfAbsent: { try local.insert($0) })
            }
            return result.authenticationCode
        }
        let first = try make(storage)
        let wire = try await first.prepare()
        precondition(storage.bytes != nil && storage.inserts == 1)
        let ack = try await acknowledgment(wire)
        let receipt = try await first.confirm(ack)
        precondition(receipt.requirement == context.requirement)
        do { _ = try await first.confirm(ack); fatalError("replayed ack") }
        catch MacPSKIssuerSession.Failure.spent {}
        let duplicate = try make(storage)
        do { _ = try await duplicate.prepare(); fatalError("duplicate staged") }
        catch PeerPSKBindingPolicy.StageError.alreadyStaged {}
        precondition(storage.inserts == 1)

        let drift = Storage(), second = try make(drift)
        let secondWire = try await second.prepare()
        let secondAck = try await acknowledgment(secondWire)
        drift.bytes = nil
        do { _ = try await second.confirm(secondAck); fatalError("missing stage accepted") }
        catch MacPSKIssuerSession.Failure.changedStage {}
        let lost = Storage()
        lost.owner = false
        let third = try make(lost)
        do { _ = try await third.prepare(); fatalError("unverified owner staged") }
        catch Storage.Fault.lost {}
        precondition(lost.inserts == 0)
        let interrupted = Storage()
        let fourth = try MacPSKIssuerSession(context: context, authenticatedExporter: exporter,
            verifyOwner: {}, readStage: { interrupted.bytes }, insertIfAbsent: {
                try interrupted.insert($0); throw Storage.Fault.interrupted
            })
        do { _ = try await fourth.prepare(); fatalError("ambiguous insert issued wire") }
        catch Storage.Fault.interrupted {}
        do { _ = try await fourth.prepare(); fatalError("ambiguous retry accepted") }
        catch MacPSKIssuerSession.Failure.spent {}
        precondition(interrupted.inserts == 1)
        final class Clock: @unchecked Sendable {
            var value = ContinuousClock().now
        }
        let clock = Clock(), expired = Storage()
        let fifth = try MacPSKIssuerSession(context: context, authenticatedExporter: exporter,
            verifyOwner: {}, readStage: { expired.bytes }, insertIfAbsent: { try expired.insert($0) },
            now: { clock.value })
        clock.value = clock.value.advanced(by: .seconds(31))
        do { _ = try await fifth.prepare(); fatalError("expired session staged secret") }
        catch MacPSKIssuerSession.Failure.expired {}
        precondition(expired.inserts == 0)
        print("Mac PSK issuer: durable stage before wire, exact acknowledgment, replay and interruption OK")
    }
}
