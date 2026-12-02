import Foundation
import CryptoKit
import XCTest
@testable import AgentApp

final class PeerPSKInstallationIntentTests: XCTestCase {
    private typealias P = PeerPSKInstallationIntentPolicy
    private func scope() -> P.Expected {
        .init(serverPublicKey: Data(repeating: 42, count: 32).base64EncodedString(),
            requirement: .init(transactionID: UUID(), clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString()),
            daemonGeneration: UUID(), rosterEpoch: UUID(), rosterRevision: 3, challenge: Data(repeating: 8, count: 32))
    }

    private func stage(_ expected: P.Expected, value: UInt8) throws -> Data {
        var record: Data?
        _ = try PeerPSKBindingPolicy.stageInitial(serverPublicKey: expected.serverPublicKey,
            requirement: expected.requirement, secret: Data(repeating: value, count: 32),
            verifyLocalState: {}, readStage: { record }, insertIfAbsent: { record = $0 })
        return try XCTUnwrap(record)
    }

    func testExactReservationDuplicateAndIndependentContext() throws {
        let expected = scope(), pin = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let original = try stage(expected, value: 17), replacement = try stage(expected, value: 18)
        var record: Data?
        var writes = 0
        func reserve() throws {
            try P.reserve(expected: expected, verifyLocalState: {}, readPin: { pin }, readStage: { original },
                readIntent: { record }, insertIfAbsent: { record = $0; writes += 1; return .inserted })
        }
        XCTAssertThrowsError(try P.verify(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { record }))
        try reserve()
        XCTAssertNoThrow(try P.verify(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { record }))
        XCTAssertThrowsError(try reserve()) { XCTAssertEqual($0 as? P.Failure, .alreadyReserved) }
        XCTAssertEqual(writes, 1)
        XCTAssertThrowsError(try P.verify(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { replacement }, readIntent: { record }))
        let changed = P.Expected(serverPublicKey: expected.serverPublicKey, requirement: expected.requirement,
            daemonGeneration: expected.daemonGeneration, rosterEpoch: expected.rosterEpoch,
            rosterRevision: expected.rosterRevision + 1, challenge: expected.challenge)
        XCTAssertThrowsError(try P.verify(expected: changed, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { record }))
        let wrongPin = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        XCTAssertThrowsError(try P.verify(expected: expected, verifyLocalState: {}, readPin: { wrongPin },
            readStage: { original }, readIntent: { record }))
    }

    func testInterruptedInsertAndReadbackDrift() throws {
        enum Interrupted: Error { case write }
        let expected = scope(), pin = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let original = try stage(expected, value: 17)
        var record: Data?
        XCTAssertThrowsError(try P.reserve(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { record }, insertIfAbsent: { record = $0; throw Interrupted.write }))
        XCTAssertNotNil(record)
        XCTAssertThrowsError(try P.reserve(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { record }, insertIfAbsent: { _ in XCTFail("second reservation"); return .inserted }))
        var reads = 0
        XCTAssertThrowsError(try P.verify(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { original }, readIntent: { reads += 1; return reads == 1 ? record : nil }))
        var stageReads = 0
        XCTAssertThrowsError(try P.verify(expected: expected, verifyLocalState: {}, readPin: { pin },
            readStage: { stageReads += 1; return stageReads == 1 ? original : nil }, readIntent: { record }))
    }
}
