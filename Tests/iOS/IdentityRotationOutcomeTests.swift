import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class IdentityRotationOutcomeTests: XCTestCase {
    private func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }

    private func context() -> IdentityRotationOutcomePolicy.Expected {
        .init(intent: .init(binding: .init(transactionID: UUID(), serverPublicKey: key(42), activePublicKey: key(3)),
                            roster: .init(epoch: UUID(), revision: 12, oldSlot: 3), candidatePublicKey: key(7)),
              daemonGeneration: UUID(), candidateSlot: 4)
    }

    func testSignedOutcomePersistsOnceAndRecoversHistoricalOnly() throws {
        let expected = context(), signer = Curve25519.Signing.PrivateKey()
        let assertion = IdentityRotationOutcomePolicy.Assertion(expected: expected, committedRevision: 13, oldPeerRetained: true)
        let bytes = try IdentityRotationOutcomePolicy.canonicalAssertion(assertion)
        let signature = try signer.signature(for: IdentityRotationOutcomePolicy.signingMessage(bytes))
        var stored: Data?
        var inserts = 0
        func persist() throws {
            try IdentityRotationOutcomePolicy.persist(expected: expected, assertionBytes: bytes, signature: signature,
                readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {}, readRecord: { stored },
                insertIfAbsent: { inserts += 1; stored = $0; return .inserted })
        }
        try persist()
        XCTAssertThrowsError(try persist()) {
            XCTAssertEqual($0 as? IdentityRotationOutcomePolicy.Failure, .alreadyRecorded)
        }
        let evidence = try IdentityRotationOutcomePolicy.recover(expected: expected,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {}, readRecord: { stored })
        XCTAssertEqual(evidence.assertion, assertion)
        XCTAssertEqual(inserts, 1)
    }

    func testWrongSignerContextAndOldPeerRevocationRejectedBeforeInsert() throws {
        let expected = context(), signer = Curve25519.Signing.PrivateKey()
        let assertion = IdentityRotationOutcomePolicy.Assertion(expected: expected, committedRevision: 13, oldPeerRetained: true)
        let bytes = try IdentityRotationOutcomePolicy.canonicalAssertion(assertion)
        let signature = try signer.signature(for: IdentityRotationOutcomePolicy.signingMessage(bytes))
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.canonicalAssertion(.init(expected: expected, committedRevision: 13, oldPeerRetained: false)))
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.canonicalAssertion(.init(expected: expected, committedRevision: 14, oldPeerRetained: true)))
        for (scope, pin, data, sig) in [
            (context(), signer.publicKey.rawRepresentation, bytes, signature),
            (expected, Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, bytes, signature),
            (expected, signer.publicKey.rawRepresentation, bytes + Data([10]), signature),
            (expected, signer.publicKey.rawRepresentation, bytes, Data(signature.dropLast()))
        ] {
            XCTAssertThrowsError(try IdentityRotationOutcomePolicy.persist(expected: scope, assertionBytes: data, signature: sig,
                readPin: { pin }, verifyReservation: {}, readRecord: { nil },
                insertIfAbsent: { _ in XCTFail("invalid evidence inserted"); return .inserted }))
        }
    }

    func testInterruptedInsertAndChangedReservationRemainRecoveryOnly() throws {
        enum Interrupted: Error { case write, reservation }
        let expected = context(), signer = Curve25519.Signing.PrivateKey()
        let bytes = try IdentityRotationOutcomePolicy.canonicalAssertion(.init(expected: expected, committedRevision: 13, oldPeerRetained: true))
        let signature = try signer.signature(for: IdentityRotationOutcomePolicy.signingMessage(bytes))
        var stored: Data?
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.persist(expected: expected, assertionBytes: bytes, signature: signature,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {}, readRecord: { stored },
            insertIfAbsent: { stored = $0; throw Interrupted.write }))
        XCTAssertNotNil(stored)
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.persist(expected: expected, assertionBytes: bytes, signature: signature,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {}, readRecord: { stored },
            insertIfAbsent: { _ in XCTFail("second insert"); return .inserted }))
        var checks = 0
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.recover(expected: expected,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {
                checks += 1
                if checks == 2 { throw Interrupted.reservation }
            }, readRecord: { stored }))
        var reads = 0
        XCTAssertThrowsError(try IdentityRotationOutcomePolicy.recover(expected: expected,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {},
            readRecord: { reads += 1; return reads == 1 ? stored : nil }))
        XCTAssertEqual(try IdentityRotationOutcomePolicy.recover(expected: expected,
            readPin: { signer.publicKey.rawRepresentation }, verifyReservation: {},
            readRecord: { stored }).assertion.expected, expected)
    }
}
