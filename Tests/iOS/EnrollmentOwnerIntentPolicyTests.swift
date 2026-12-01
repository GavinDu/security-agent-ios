import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class EnrollmentOwnerIntentPolicyTests: XCTestCase {
    private typealias Policy = EnrollmentOwnerIntentPolicy
    private func fixture() -> (Policy.Expected, Policy.Scope, UUID, Data) {
        let server = Data(repeating: 42, count: 32).base64EncodedString()
        let client = Data(repeating: 7, count: 32).base64EncodedString()
        let request = UUID()
        return (.init(requestID: request, transactionID: UUID(), serverPublicKey: server,
                      clientPublicKey: client, rosterEpoch: UUID(), revision: 5, slot: 9),
                .init(requestID: request, serverPublicKey: server, clientPublicKey: client),
                UUID(), Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
    }

    func testExactDurableIntentRetryAndRestartRecovery() throws {
        let (expected, scope, generation, pin) = fixture()
        var stored: Data?
        var inserts = 0
        func persist() throws -> Policy.Recovered {
            try Policy.persist(expected: expected, daemonGeneration: generation,
                readPin: { pin }, readIntent: { stored },
                insertIfAbsent: { inserts += 1; stored = $0 })
        }
        XCTAssertEqual(try persist().expected, expected)
        XCTAssertEqual(try persist().daemonGeneration, generation)
        XCTAssertEqual(inserts, 1)
        let bytes = try XCTUnwrap(stored)
        let recovered = try Policy.recover(scope: scope, readPin: { pin }, readIntent: { stored })
        XCTAssertEqual(recovered.expected, expected)
        XCTAssertEqual(recovered.daemonGeneration, generation)
        XCTAssertEqual(stored, bytes)
        XCTAssertEqual(inserts, 1)
        XCTAssertThrowsError(try Policy.persist(expected: expected, daemonGeneration: UUID(),
            readPin: { pin }, readIntent: { stored }, insertIfAbsent: { _ in XCTFail("overwritten") }))
        XCTAssertEqual(stored, bytes)
    }

    func testInterruptedInsertRecoversButMissingOrDriftingIntentFails() throws {
        struct Interrupted: Error {}
        let (expected, scope, generation, pin) = fixture()
        var stored: Data?
        XCTAssertThrowsError(try Policy.persist(expected: expected, daemonGeneration: generation,
            readPin: { pin }, readIntent: { stored },
            insertIfAbsent: { stored = $0; throw Interrupted() }))
        XCTAssertEqual(try Policy.recover(scope: scope, readPin: { pin }, readIntent: { stored }).expected, expected)
        XCTAssertThrowsError(try Policy.recover(scope: scope, readPin: { pin }, readIntent: { nil }))
        var reads = 0
        XCTAssertThrowsError(try Policy.recover(scope: scope, readPin: { pin }, readIntent: {
            reads += 1
            return reads == 1 ? stored : nil
        }))
        var pins = 0
        XCTAssertThrowsError(try Policy.recover(scope: scope, readPin: {
            pins += 1
            return pins == 1 ? pin : Data(repeating: 1, count: 32)
        }, readIntent: { stored })) {
            XCTAssertEqual($0 as? Policy.Failure, .pinChanged)
        }
    }

    func testFreshExchangeReservationNeverReopensAnExactOrInterruptedIntent() throws {
        struct Interrupted: Error {}
        let (expected, scope, generation, pin) = fixture()
        var stored: Data?
        var inserts = 0
        func reserve(interrupt: Bool = false) throws -> Policy.Recovered {
            try Policy.persist(expected: expected, daemonGeneration: generation, mode: .freshExchange,
                readPin: { pin }, readIntent: { stored }, insertIfAbsent: {
                    inserts += 1
                    stored = $0
                    if interrupt { throw Interrupted() }
                })
        }
        XCTAssertEqual(try reserve().expected, expected)
        let exact = try XCTUnwrap(stored)
        XCTAssertThrowsError(try reserve()) {
            XCTAssertEqual($0 as? Policy.Failure, .alreadyReserved)
        }
        XCTAssertEqual(inserts, 1)
        XCTAssertEqual(stored, exact)
        XCTAssertEqual(try Policy.recover(scope: scope, readPin: { pin }, readIntent: { stored }).expected, expected)
        // Separate simulated initial storage, then an ambiguous write.
        stored = nil
        XCTAssertThrowsError(try reserve(interrupt: true))
        XCTAssertThrowsError(try reserve()) {
            XCTAssertEqual($0 as? Policy.Failure, .alreadyReserved)
        }
        XCTAssertEqual(inserts, 2)
        XCTAssertEqual(try Policy.recover(scope: scope, readPin: { pin }, readIntent: { stored }).expected, expected)
    }

    func testWrongScopePinAndNoncanonicalRecordsRejected() throws {
        let (expected, scope, generation, pin) = fixture()
        var stored: Data?
        _ = try Policy.persist(expected: expected, daemonGeneration: generation,
            readPin: { pin }, readIntent: { stored }, insertIfAbsent: { stored = $0 })
        let exact = try XCTUnwrap(stored)
        let (_, wrong, _, otherPin) = fixture()
        XCTAssertThrowsError(try Policy.recover(scope: wrong, readPin: { pin }, readIntent: { exact }))
        XCTAssertThrowsError(try Policy.recover(scope: scope, readPin: { otherPin }, readIntent: { exact }))
        for bad in [Data(), Data(exact.dropLast()), Data(" ".utf8) + exact, Data(repeating: 0, count: 2049)] {
            XCTAssertThrowsError(try Policy.recover(scope: scope, readPin: { pin }, readIntent: { bad }))
        }
        let zero = try XCTUnwrap(UUID(uuidString: "00000000-0000-0000-0000-000000000000"))
        XCTAssertThrowsError(try Policy.persist(expected: expected, daemonGeneration: zero,
            readPin: { pin }, readIntent: { XCTFail("read invalid context"); return nil },
            insertIfAbsent: { _ in XCTFail("invalid insertion") }))
    }

    func testRecoveredOwnerIntentBindsActualSignedClaimRecovery() throws {
        let (expected, scope, generation, _) = fixture()
        let signer = Curve25519.Signing.PrivateKey()
        let pin = signer.publicKey.rawRepresentation
        var intent: Data?
        _ = try Policy.persist(expected: expected, daemonGeneration: generation,
            readPin: { pin }, readIntent: { intent }, insertIfAbsent: { intent = $0 })
        let recovered = try Policy.recover(scope: scope, readPin: { pin }, readIntent: { intent })
        let object: [String: Any] = ["version": 1, "kind": "enrollment-committed",
            "requestID": expected.requestID.uuidString, "transactionID": expected.transactionID.uuidString,
            "serverPublicKey": expected.serverPublicKey, "clientPublicKey": expected.clientPublicKey,
            "rosterEpoch": expected.rosterEpoch.uuidString, "revision": expected.revision, "slot": Int(expected.slot)]
        let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        let signature = try signer.signature(for: VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: bytes))
        let verified = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: bytes,
            signature: signature, trust: .init(signingPublicKey: pin, expected: recovered.expected))
        var claim: Data?
        _ = try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {},
            readClaim: { claim }, insertIfAbsent: { claim = $0; return .inserted })
        let evidence = try VerifiedEnrollmentReceiptPolicy.recoverEvidence(expected: recovered.expected,
            readPersistedPin: { pin }, readClaim: { claim })
        XCTAssertEqual(evidence.transactionID, expected.transactionID)
        XCTAssertEqual(evidence.reservation.slot, expected.slot)
        XCTAssertThrowsError(try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {},
            readClaim: { claim }, insertIfAbsent: { _ in XCTFail("reclaim"); return .inserted }))
    }
}
