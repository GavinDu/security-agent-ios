import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class PeerPSKConfidentialEnvelopeTests: XCTestCase {
    private func context() -> PeerPSKConfidentialEnvelope.Context {
        .init(serverPublicKey: Data(repeating: 42, count: 32).base64EncodedString(),
              requirement: .init(transactionID: UUID(), clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString()),
              challenge: Data(repeating: 9, count: 32))
    }

    func testExactEnvelopeStagesOnceAndRejectsReplay() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let issuer = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let recipient = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        let secret = Data(repeating: 8, count: 32)
        let wire = try await issuer.seal(secret)
        XCTAssertEqual(wire.count, 60)
        XCTAssertNotEqual(wire, secret)
        let receipt = try await recipient.openAndStage(wire) { server, requirement, plaintext in
            XCTAssertEqual(plaintext, secret)
            XCTAssertEqual(server, c.serverPublicKey)
            XCTAssertEqual(requirement, c.requirement)
            return .init(serverPublicKey: server, requirement: requirement)
        }
        XCTAssertEqual(receipt.requirement, c.requirement)
        do {
            _ = try await recipient.openAndStage(wire) { _, _, _ in XCTFail("replay staged"); throw CancellationError() }
            XCTFail("replay accepted")
        } catch PeerPSKConfidentialEnvelope.Failure.spent {}
        do { _ = try await issuer.seal(secret); XCTFail("issuer reused") }
        catch PeerPSKConfidentialEnvelope.Failure.spent {}
    }

    func testTamperingWrongContextAndWrongExporterConsumeBeforeStaging() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let issuer = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let wire = try await issuer.seal(Data(repeating: 8, count: 32))
        let contexts: [PeerPSKConfidentialEnvelope.Context] = [
            .init(serverPublicKey: Data(repeating: 43, count: 32).base64EncodedString(), requirement: c.requirement, challenge: c.challenge),
            .init(serverPublicKey: c.serverPublicKey, requirement: .init(transactionID: UUID(), clientPublicKey: c.requirement.clientPublicKey), challenge: c.challenge),
            .init(serverPublicKey: c.serverPublicKey, requirement: .init(transactionID: c.requirement.transactionID, clientPublicKey: Data(repeating: 6, count: 32).base64EncodedString()), challenge: c.challenge),
            .init(serverPublicKey: c.serverPublicKey, requirement: c.requirement, challenge: Data(repeating: 10, count: 32))
        ]
        for altered in contexts {
            let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: altered, authenticatedExporter: exporter)
            do { _ = try await receiver.openAndStage(wire) { _, _, _ in XCTFail("wrong context staged"); throw CancellationError() }; XCTFail("accepted") }
            catch PeerPSKConfidentialEnvelope.Failure.invalidEnvelope {}
        }
        let wrong = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: SymmetricKey(size: .bits256))
        do { _ = try await wrong.openAndStage(wire) { _, _, _ in XCTFail("wrong exporter staged"); throw CancellationError() }; XCTFail("accepted") }
        catch PeerPSKConfidentialEnvelope.Failure.invalidEnvelope {}
        for index in wire.indices {
            var damaged = wire
            damaged[index] ^= 1
            let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
            do { _ = try await receiver.openAndStage(damaged) { _, _, _ in XCTFail("tamper staged"); throw CancellationError() }; XCTFail("accepted") }
            catch PeerPSKConfidentialEnvelope.Failure.invalidEnvelope {}
            do { _ = try await receiver.openAndStage(wire) { _, _, _ in XCTFail("retry staged"); throw CancellationError() }; XCTFail("accepted") }
            catch PeerPSKConfidentialEnvelope.Failure.spent {}
        }
        for bad in [Data(), Data(wire.dropLast()), wire + Data([0])] {
            let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
            do { _ = try await receiver.openAndStage(bad) { _, _, _ in XCTFail("bad length staged"); throw CancellationError() }; XCTFail("accepted") }
            catch PeerPSKConfidentialEnvelope.Failure.invalidEnvelope {}
        }
    }

    private final class StageStore: @unchecked Sendable {
        // All test calls are sequential, with no concurrent readers.
        private var bytes: Data?
        func stage(server: String, requirement: PeerPSKRequirement, secret: Data) throws -> PeerPSKBindingPolicy.StageReceipt {
            try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server, requirement: requirement,
                secret: secret, mode: .freshEnvelope, verifyLocalState: {}, readStage: { self.bytes },
                insertIfAbsent: { self.bytes = $0 })
        }
    }

    func testNewRecipientCannotRestageAnExistingTransaction() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let issuer = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let wire = try await issuer.seal(Data(repeating: 8, count: 32))
        let storage = StageStore()
        let first = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        let receipt = try await first.openAndStage(wire) { server, requirement, secret in
            try storage.stage(server: server, requirement: requirement, secret: secret)
        }
        XCTAssertEqual(receipt.requirement, c.requirement)
        let second = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        do {
            _ = try await second.openAndStage(wire) { server, requirement, secret in
                try storage.stage(server: server, requirement: requirement, secret: secret)
            }
            XCTFail("existing stage returned as fresh")
        } catch PeerPSKBindingPolicy.StageError.alreadyStaged {}
    }

    func testStageAcknowledgmentBindsExactCiphertextAndIsOneShot() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let issuer = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let secret = Data(repeating: 8, count: 32)
        let wire = try await issuer.seal(secret)
        let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        let storage = StageStore()
        let ack = try await receiver.openAndStageConfirmed(wire) { server, requirement, secret in
            try storage.stage(server: server, requirement: requirement, secret: secret)
        }
        XCTAssertEqual(ack.authenticationCode.count, 32)
        XCTAssertNotEqual(ack.authenticationCode, secret)
        let confirmed = try await issuer.verifyStagedAcknowledgment(ack.authenticationCode)
        XCTAssertEqual(confirmed, ack.receipt)
        do { _ = try await issuer.verifyStagedAcknowledgment(ack.authenticationCode); XCTFail("replayed ack") }
        catch PeerPSKConfidentialEnvelope.Failure.spent {}
        // Another issuer, even with identical secret/context/exporter,
        // uses a new ciphertext and must reject the old acknowledgment.
        let second = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let otherWire = try await second.seal(secret)
        XCTAssertNotEqual(wire, otherWire)
        do { _ = try await second.verifyStagedAcknowledgment(ack.authenticationCode); XCTFail("wrong transcript") }
        catch PeerPSKConfidentialEnvelope.Failure.invalidAcknowledgment {}
    }

    func testInvalidAcknowledgmentConsumesIssuerAndStorageFailureReturnsNoProof() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let secret = Data(repeating: 8, count: 32)
        let issuer = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let wire = try await issuer.seal(secret)
        let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        do {
            _ = try await receiver.openAndStageConfirmed(wire) { _, _, _ in throw CancellationError() }
            XCTFail("failed storage produced proof")
        } catch is CancellationError {}
        let fresh = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        let storage = StageStore()
        let ack = try await fresh.openAndStageConfirmed(wire) { server, requirement, secret in
            try storage.stage(server: server, requirement: requirement, secret: secret)
        }
        var damaged = ack.authenticationCode
        damaged[damaged.startIndex] ^= 1
        do { _ = try await issuer.verifyStagedAcknowledgment(damaged); XCTFail("tampered proof") }
        catch PeerPSKConfidentialEnvelope.Failure.invalidAcknowledgment {}
        do { _ = try await issuer.verifyStagedAcknowledgment(ack.authenticationCode); XCTFail("retry accepted") }
        catch PeerPSKConfidentialEnvelope.Failure.spent {}
    }

    func testRoleAndStorageFailureAreTerminal() async throws {
        let c = context()
        let exporter = SymmetricKey(size: .bits256)
        let sender = try PeerPSKConfidentialEnvelope(role: .issuer, context: c, authenticatedExporter: exporter)
        let wire = try await sender.seal(Data(repeating: 8, count: 32))
        let receiver = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        do { _ = try await receiver.openAndStage(wire) { _, _, _ in throw CancellationError() }; XCTFail("accepted") }
        catch is CancellationError {}
        do { _ = try await receiver.openAndStage(wire) { _, _, _ in XCTFail("storage retry"); throw CancellationError() }; XCTFail("accepted") }
        catch PeerPSKConfidentialEnvelope.Failure.spent {}
        let wrong = try PeerPSKConfidentialEnvelope(role: .recipient, context: c, authenticatedExporter: exporter)
        do { _ = try await wrong.seal(Data(repeating: 8, count: 32)); XCTFail("wrong role") }
        catch PeerPSKConfidentialEnvelope.Failure.wrongRole {}
        do { _ = try await wrong.openAndStage(wire) { _, _, _ in XCTFail("wrong role retry"); throw CancellationError() }; XCTFail("accepted") }
        catch PeerPSKConfidentialEnvelope.Failure.spent {}
    }
}
