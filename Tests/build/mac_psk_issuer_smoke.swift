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
        // The fake daemon supplies proof from its independently simulated
        // installed key. This is not a live Rust daemon acceptance test.
        let attestationStore = Storage(), attestor = try make(attestationStore)
        let attestationWire = try await attestor.prepare()
        let attestationAck = try await acknowledgment(attestationWire)
        let expected = PeerPSKInstallationEvidencePolicy.Expected(serverPublicKey: context.serverPublicKey,
            requirement: context.requirement, daemonGeneration: UUID(), rosterEpoch: UUID(),
            rosterRevision: 1, challenge: Data(repeating: 8, count: 32))
        let signer = Curve25519.Signing.PrivateKey()
        let installed = try PeerPSKBindingPolicy.select(serverPublicKey: context.serverPublicKey,
            clientPublicKey: context.requirement.clientPublicKey, legacyPresent: false,
            boundRecord: attestationStore.bytes, requirement: context.requirement)!
        let assertion = try await attestor.confirmAndAttestInstallation(attestationAck, expected: expected,
            readInstalledProof: { e in
                try PeerPSKInstallationEvidencePolicy.makeProof(assertion: .init(expected: e), secret: installed)
            }, signingKey: signer)
        precondition(signer.publicKey.isValidSignature(assertion.signature, for:
            PeerPSKInstallationEvidencePolicy.signingMessage(assertionBytes: assertion.bytes, proof: assertion.proof)))
        let decoded = try JSONDecoder().decode(PeerPSKInstallationEvidencePolicy.Assertion.self, from: assertion.bytes)
        precondition(decoded.expected == expected)
        let proofValid = try PeerPSKInstallationEvidencePolicy.acceptsProof(assertion.proof, assertion: decoded, secret: installed)
        precondition(proofValid)
        do { _ = try await attestor.confirm(attestationAck); fatalError("attestation replay") }
        catch MacPSKIssuerSession.Failure.spent {}

        let mismatchStore = Storage(), mismatch = try make(mismatchStore)
        let mismatchWire = try await mismatch.prepare()
        let mismatchAck = try await acknowledgment(mismatchWire)
        do {
            _ = try await mismatch.confirmAndAttestInstallation(mismatchAck, expected: expected,
                readInstalledProof: { e in
                    let wrong = Data(repeating: 3, count: 32)
                    return try PeerPSKInstallationEvidencePolicy.makeProof(assertion: .init(expected: e), secret: wrong)
                }, signingKey: signer)
            fatalError("mismatched installed proof")
        } catch MacPSKIssuerSession.Failure.invalidInstallation {}
        do { _ = try await mismatch.confirm(mismatchAck); fatalError("mismatch replay") }
        catch MacPSKIssuerSession.Failure.spent {}
        final class Observations: @unchecked Sendable { var count = 0 }
        let driftStore = Storage(), drifting = try make(driftStore), observations = Observations()
        let driftWire = try await drifting.prepare()
        let driftAck = try await acknowledgment(driftWire)
        let driftSecret = try PeerPSKBindingPolicy.select(serverPublicKey: context.serverPublicKey,
            clientPublicKey: context.requirement.clientPublicKey, legacyPresent: false,
            boundRecord: driftStore.bytes, requirement: context.requirement)!
        do {
            _ = try await drifting.confirmAndAttestInstallation(driftAck, expected: expected,
                readInstalledProof: { e in
                    observations.count += 1
                    if observations.count == 2 { driftStore.owner = false }
                    return try PeerPSKInstallationEvidencePolicy.makeProof(assertion: .init(expected: e), secret: driftSecret)
                }, signingKey: signer)
            fatalError("lost owner returned assertion")
        } catch Storage.Fault.lost {}
        precondition(observations.count == 2)
        print("Mac PSK issuer: durable stage before wire, exact acknowledgment, replay and interruption OK")
        print("Mac PSK issuer: fenced installation proof, mismatch and owner loss OK")
    }
}
