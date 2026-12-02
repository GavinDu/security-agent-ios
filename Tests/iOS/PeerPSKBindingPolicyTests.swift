import Foundation
import XCTest
@testable import AgentApp

final class PeerPSKBindingPolicyTests: XCTestCase {
    private func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }
    private let transaction = UUID(uuidString: "12345678-1234-1234-1234-123456789ABC")!
    private var requirement: PeerPSKRequirement { .init(transactionID: transaction, clientPublicKey: key(7)) }
    private func record(server: String, client: String, secret: Data, version: Int = 2,
                        extra: Bool = false) throws -> Data {
        var object: [String: Any] = ["version": version, "serverPublicKey": server,
            "clientPublicKey": client, "transactionID": transaction.uuidString, "presharedKey": secret.base64EncodedString()]
        if extra { object["unknown"] = true }
        // Match Foundation's canonical JSONEncoder sorted-key escaping.
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    func testCanonicalSecretContainingSlash() throws {
        struct Fixture: Encodable {
            let version = 2
            let transactionID: UUID
            let serverPublicKey: String
            let clientPublicKey: String
            let presharedKey: Data
        }
        let server = key(42), client = key(7), secret = Data(repeating: 255, count: 32)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bound = try encoder.encode(Fixture(transactionID: transaction, serverPublicKey: server,
            clientPublicKey: client, presharedKey: secret))
        XCTAssertEqual(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: bound, requirement: requirement), secret)
        XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: bound + Data([10]), requirement: requirement))
    }

    func testAbsentAndExactBoundPSK() throws {
        let server = key(42), client = key(7), secret = Data(repeating: 8, count: 32)
        XCTAssertNil(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: nil, requirement: nil))
        let bound = try record(server: server, client: client, secret: secret)
        XCTAssertEqual(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: bound, requirement: requirement), secret)
    }

    func testLegacyCannotDowngradeOrOverrideBoundKey() throws {
        let server = key(42), client = key(7)
        let bound = try record(server: server, client: client, secret: Data(repeating: 8, count: 32))
        for value in [nil, Optional(bound)] {
            XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
                clientPublicKey: client, legacyPresent: true, boundRecord: value, requirement: requirement)) {
                XCTAssertEqual($0 as? PeerPSKBindingPolicy.SelectionError, .unboundLegacy)
            }
        }
    }

    func testWrongPeerMalformedZeroAndUnknownRecordsFailClosed() throws {
        let server = key(42), client = key(7), secret = Data(repeating: 8, count: 32)
        let bad = [try record(server: key(43), client: client, secret: secret),
                   try record(server: server, client: key(9), secret: secret),
                   try record(server: server, client: client, secret: Data(repeating: 0, count: 32)),
                   try record(server: server, client: client, secret: Data(repeating: 8, count: 31)),
                   try record(server: server, client: client, secret: secret, version: 1),
                   try record(server: server, client: client, secret: secret, extra: true),
                   Data("invalid".utf8), Data(repeating: 65, count: 2049)]
        for value in bad {
            XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
                clientPublicKey: client, legacyPresent: false, boundRecord: value, requirement: requirement))
        }
        XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: server, legacyPresent: false, boundRecord: nil, requirement: nil))
    }
    func testRequiredMissingAndUnmarkedRecordAreRejected() throws {
        let server = key(42), client = key(7)
        let bound = try record(server: server, client: client, secret: Data(repeating: 8, count: 32))
        XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: nil, requirement: requirement)) {
            XCTAssertEqual($0 as? PeerPSKBindingPolicy.SelectionError, .missingRequired)
        }
        XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
            clientPublicKey: client, legacyPresent: false, boundRecord: bound, requirement: nil)) {
            XCTAssertEqual($0 as? PeerPSKBindingPolicy.SelectionError, .unexpectedRecord)
        }
        for wrong in [PeerPSKRequirement(transactionID: UUID(), clientPublicKey: client),
                      PeerPSKRequirement(transactionID: transaction, clientPublicKey: key(9))] {
            XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
                clientPublicKey: client, legacyPresent: false, boundRecord: bound, requirement: wrong))
        }
    }

    func testInitialStageRetryAndConflictingSecret() throws {
        let server = key(42), secret = Data(repeating: 8, count: 32)
        var stored: Data?
        var writes = 0
        func stage(_ value: Data, _ marker: PeerPSKRequirement) throws -> PeerPSKBindingPolicy.StageReceipt {
            try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server, requirement: marker,
                secret: value, verifyLocalState: {}, readStage: { stored },
                insertIfAbsent: { bytes in writes += 1; if stored == nil { stored = bytes } })
        }
        let receipt = try stage(secret, requirement)
        XCTAssertEqual(receipt.serverPublicKey, server)
        XCTAssertEqual(receipt.requirement, requirement)
        XCTAssertEqual(try stage(secret, requirement), receipt)
        XCTAssertEqual(writes, 1)
        XCTAssertThrowsError(try stage(Data(repeating: 9, count: 32), requirement))
        XCTAssertThrowsError(try stage(secret, .init(transactionID: UUID(), clientPublicKey: key(7))))
        XCTAssertThrowsError(try stage(Data(repeating: 0, count: 32), requirement))
        XCTAssertEqual(writes, 1)
    }

    func testFreshEnvelopeCannotReturnExistingOrAmbiguouslyInsertedStage() throws {
        enum Interrupted: Error { case afterWrite }
        let server = key(42), secret = Data(repeating: 8, count: 32)
        var stored: Data?
        var writes = 0
        func stage(interrupt: Bool = false) throws -> PeerPSKBindingPolicy.StageReceipt {
            try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server, requirement: requirement,
                secret: secret, mode: .freshEnvelope, verifyLocalState: {}, readStage: { stored },
                insertIfAbsent: { bytes in
                    writes += 1
                    stored = bytes
                    if interrupt { throw Interrupted.afterWrite }
                })
        }
        XCTAssertThrowsError(try stage(interrupt: true))
        let original = try XCTUnwrap(stored)
        XCTAssertThrowsError(try stage()) {
            XCTAssertEqual($0 as? PeerPSKBindingPolicy.StageError, .alreadyStaged)
        }
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(stored, original)
        let recovered = try PeerPSKBindingPolicy.recoverInitial(serverPublicKey: server,
            requirement: requirement, expectedSecret: secret, verifyLocalState: {}, readStage: { stored })
        XCTAssertEqual(recovered.requirement, requirement)
        XCTAssertEqual(writes, 1)
    }

    func testPendingStageBlocksEverySelectionShape() throws {
        let server = key(42), client = key(7)
        let bound = try record(server: server, client: client, secret: Data(repeating: 8, count: 32))
        for marker in [nil, Optional(requirement)] {
            for candidate in [nil, Optional(bound)] {
                XCTAssertThrowsError(try PeerPSKBindingPolicy.select(serverPublicKey: server,
                    clientPublicKey: client, legacyPresent: false, boundRecord: candidate,
                    requirement: marker, pendingStagePresent: true)) {
                    XCTAssertEqual($0 as? PeerPSKBindingPolicy.SelectionError, .pendingStage)
                }
            }
        }
    }

    func testReadOnlyStageRecoveryRequiresExactStableWinner() throws {
        let server = key(42), secret = Data(repeating: 8, count: 32)
        var stored: Data?
        let receipt = try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server,
            requirement: requirement, secret: secret, verifyLocalState: {},
            readStage: { stored }, insertIfAbsent: { stored = $0 })
        let original = stored
        func recover(_ expected: Data, _ marker: PeerPSKRequirement,
                     verify: () throws -> Void = {}, read: () throws -> Data?) throws -> PeerPSKBindingPolicy.StageReceipt {
            try PeerPSKBindingPolicy.recoverInitial(serverPublicKey: server,
                requirement: marker, expectedSecret: expected, verifyLocalState: verify, readStage: read)
        }
        XCTAssertEqual(try recover(secret, requirement, read: { stored }), receipt)
        XCTAssertThrowsError(try recover(Data(repeating: 9, count: 32), requirement, read: { stored }))
        XCTAssertThrowsError(try recover(secret, .init(transactionID: UUID(), clientPublicKey: key(7)), read: { stored }))
        XCTAssertThrowsError(try recover(secret, requirement, read: { nil }))
        var reads = 0
        XCTAssertThrowsError(try recover(secret, requirement, read: {
            reads += 1
            return reads == 1 ? stored : nil
        })) { XCTAssertEqual($0 as? PeerPSKBindingPolicy.StageError, .missingWinner) }
        enum Changed: Error { case local }
        var checks = 0
        XCTAssertThrowsError(try recover(secret, requirement, verify: {
            checks += 1
            if checks == 2 { throw Changed.local }
        }, read: { stored }))
        XCTAssertEqual(stored, original)
    }

    func testInitialStageReadbackAndLocalStateFailure() throws {
        enum Local: Error, Equatable { case changed }
        let secret = Data(repeating: 8, count: 32), server = key(42)
        var checks = 0
        var stored: Data?
        XCTAssertThrowsError(try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server,
            requirement: requirement, secret: secret, verifyLocalState: {
                checks += 1
                if checks == 3 { throw Local.changed }
            }, readStage: { stored }, insertIfAbsent: { stored = $0 })) {
                XCTAssertEqual($0 as? Local, .changed)
        }
        XCTAssertNotNil(stored) // fail closed; no silent cleanup or activation
        XCTAssertThrowsError(try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server,
            requirement: requirement, secret: secret, verifyLocalState: {},
            readStage: { nil }, insertIfAbsent: { _ in })) {
                XCTAssertEqual($0 as? PeerPSKBindingPolicy.StageError, .missingWinner)
        }
        var reads = 0
        XCTAssertThrowsError(try PeerPSKBindingPolicy.stageInitial(serverPublicKey: server,
            requirement: requirement, secret: secret, verifyLocalState: {},
            readStage: { reads += 1; return reads == 1 ? nil : Data("other".utf8) },
            insertIfAbsent: { _ in })) {
                XCTAssertEqual($0 as? PeerPSKBindingPolicy.StageError, .conflict)
        }
    }
}
