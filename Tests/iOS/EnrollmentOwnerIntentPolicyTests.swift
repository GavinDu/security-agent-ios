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
}
