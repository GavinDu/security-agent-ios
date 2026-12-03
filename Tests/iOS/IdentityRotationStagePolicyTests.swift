import Foundation
import XCTest
import CryptoKit
@testable import AgentApp

final class IdentityRotationStagePolicyTests: XCTestCase {
    private func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }
    private func derive(_ data: Data) throws -> String {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data)
            .publicKey.rawRepresentation.base64EncodedString()
    }

    func testScopedCandidateCustodyRequiresExactStableOwnerAndStage() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        let candidate = Data(repeating: 7, count: 32)
        var stored: Data?
        let receipt = try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { active },
            readStage: { stored }, generateCandidate: { candidate }, derivePublicKey: derive,
            insertIfAbsent: { stored = $0; return .inserted })
        let original = stored
        var uses = 0
        func run(owner: () throws -> Void, use: (Data) throws -> Void) throws {
            try IdentityRotationStagePolicy.withCandidateSecret(binding: binding,
                expectedCandidatePublicKey: receipt.candidatePublicKey, readActivePublicKey: { active },
                readStage: { stored }, derivePublicKey: derive, verifyOwner: owner, use: use)
        }
        try run(owner: {}, use: { secret in uses += 1; XCTAssertEqual(secret, candidate) })
        XCTAssertEqual(stored, original)
        enum LostOwner: Error { case lost }
        XCTAssertThrowsError(try run(owner: { throw LostOwner.lost },
            use: { _ in XCTFail("missing owner accessed candidate") }))
        var checks = 0
        XCTAssertThrowsError(try run(owner: {
            checks += 1
            if checks == 3 { throw LostOwner.lost }
        }, use: { _ in uses += 1 }))
        XCTAssertEqual(uses, 2)
        XCTAssertThrowsError(try run(owner: {}, use: { _ in stored = nil }))
        stored = original
        XCTAssertThrowsError(try IdentityRotationStagePolicy.withCandidateSecret(binding: binding,
            expectedCandidatePublicKey: key(99), readActivePublicKey: { active }, readStage: { stored },
            derivePublicKey: derive, verifyOwner: {}, use: { _ in XCTFail("wrong candidate used") }))
    }

    func testInsertOnlyRetryAndDifferentTransactionConflict() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        let candidate = Data(repeating: 7, count: 32)
        var stored: Data?
        var inserts = 0
        func stage(_ request: IdentityRotationStagePolicy.Binding) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.stage(binding: request, readActivePublicKey: { active },
                readStage: { stored }, generateCandidate: { candidate }, derivePublicKey: derive,
                insertIfAbsent: { bytes in inserts += 1; stored = bytes; return .inserted })
        }
        let receipt = try stage(binding)
        XCTAssertEqual(receipt.candidatePublicKey, try derive(candidate))
        XCTAssertEqual(try stage(binding), receipt)
        XCTAssertEqual(inserts, 1)
        XCTAssertThrowsError(try stage(.init(transactionID: UUID(),
            serverPublicKey: binding.serverPublicKey, activePublicKey: active)))
        XCTAssertEqual(inserts, 1)
        stored = Data("corrupt".utf8)
        XCTAssertThrowsError(try stage(binding))
        XCTAssertEqual(inserts, 1)
    }

    func testDuplicateRaceReturnsPersistedWinnerAndActiveChangeBlocks() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var winner: Data?
        let prior = try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { active },
            readStage: { winner }, generateCandidate: { Data(repeating: 7, count: 32) },
            derivePublicKey: derive, insertIfAbsent: { winner = $0; return .inserted })
        var visible: Data?
        let retried = try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { active },
            readStage: { visible }, generateCandidate: { Data(repeating: 11, count: 32) },
            derivePublicKey: derive, insertIfAbsent: { _ in visible = winner; return .alreadyExists })
        XCTAssertEqual(prior, retried)
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { self.key(9) }, readStage: { visible },
            generateCandidate: { XCTFail("generated after active change"); return Data() },
            derivePublicKey: derive, insertIfAbsent: { _ in XCTFail("inserted"); return .inserted }))
    }

    func testSameDerivedPublicKeyAndMissingReadbackFailClosed() throws {
        let activeSecret = Data(repeating: 3, count: 32)
        let active = try derive(activeSecret)
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { nil }, generateCandidate: { activeSecret },
            derivePublicKey: derive, insertIfAbsent: { _ in XCTFail("same identity staged"); return .inserted }))
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { nil },
            generateCandidate: { Data(repeating: 7, count: 32) },
            derivePublicKey: derive, insertIfAbsent: { _ in .inserted }))
    }

    func testActiveChangeAfterInsertRetainsCandidateAndBlocksReceipt() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let replacement = try derive(Data(repeating: 11, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var stored: Data?
        var current = active
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { current }, readStage: { stored },
            generateCandidate: { Data(repeating: 7, count: 32) }, derivePublicKey: derive,
            insertIfAbsent: { bytes in stored = bytes; current = replacement; return .inserted })) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .activeChanged)
            }
        XCTAssertNotNil(stored)
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { current }, readStage: { stored },
            generateCandidate: { XCTFail("generated after active change"); return Data() },
            derivePublicKey: derive, insertIfAbsent: { _ in XCTFail("overwrote stage"); return .inserted }))
    }

    func testDerivedPublicKeyMustMatchStoredSecretAndUnknownFieldsRejected() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var stored: Data?
        func stage() throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { active },
                readStage: { stored }, generateCandidate: { Data(repeating: 7, count: 32) },
                derivePublicKey: derive, insertIfAbsent: { stored = $0; return .inserted })
        }
        _ = try stage()
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(stored)) as? [String: Any])
        object["candidatePrivateKey"] = Data(repeating: 11, count: 32).base64EncodedString()
        stored = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertThrowsError(try stage())
        object["candidatePrivateKey"] = Data(repeating: 7, count: 32).base64EncodedString()
        object["unexpected"] = true
        stored = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertThrowsError(try stage())
    }

    func testRecoveryIsReadOnlyExactAndFailsClosed() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var stored: Data?
        let initial = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { stored },
            generateCandidate: { Data(repeating: 7, count: 32) },
            derivePublicKey: derive, insertIfAbsent: { stored = $0; return .inserted })
        let original = stored
        func recover(_ request: IdentityRotationStagePolicy.Binding) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.recover(binding: request,
                expectedCandidatePublicKey: initial.candidatePublicKey,
                readActivePublicKey: { active }, readStage: { stored }, derivePublicKey: derive)
        }
        XCTAssertEqual(try recover(binding), initial)
        for request in [
            IdentityRotationStagePolicy.Binding(transactionID: UUID(), serverPublicKey: key(42), activePublicKey: active),
            IdentityRotationStagePolicy.Binding(transactionID: binding.transactionID, serverPublicKey: key(43), activePublicKey: active)
        ] {
            XCTAssertThrowsError(try recover(request)) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .conflict)
            }
        }
        XCTAssertEqual(stored, original)
        var checks = 0
        XCTAssertThrowsError(try IdentityRotationStagePolicy.recover(binding: binding,
            expectedCandidatePublicKey: initial.candidatePublicKey,
            readActivePublicKey: { checks += 1; return checks == 1 ? active : self.key(9) },
            readStage: { stored }, derivePublicKey: derive)) {
            XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .activeChanged)
        }
        stored = nil
        XCTAssertThrowsError(try recover(binding)) {
            XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .missingWinner)
        }
        stored = Data("invalid".utf8)
        XCTAssertThrowsError(try recover(binding)) {
            XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .invalidRecord)
        }
    }

    func testRecoveryRejectsCanonicalCandidateReplacementAndDrift() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var first: Data?
        var other: Data?
        let receipt = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { first },
            generateCandidate: { Data(repeating: 7, count: 32) }, derivePublicKey: derive,
            insertIfAbsent: { first = $0; return .inserted })
        let replacement = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { other },
            generateCandidate: { Data(repeating: 11, count: 32) }, derivePublicKey: derive,
            insertIfAbsent: { other = $0; return .inserted })
        XCTAssertNotEqual(receipt.candidatePublicKey, replacement.candidatePublicKey)
        func recover(_ read: () throws -> Data?) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.recover(binding: binding,
                expectedCandidatePublicKey: receipt.candidatePublicKey,
                readActivePublicKey: { active }, readStage: read, derivePublicKey: derive)
        }
        XCTAssertThrowsError(try recover { other }) {
            XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .candidateChanged)
        }
        var reads = 0
        XCTAssertThrowsError(try recover {
            reads += 1
            return reads == 1 ? first : other
        }) { XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .candidateChanged) }
        reads = 0
        XCTAssertThrowsError(try recover {
            reads += 1
            return reads == 1 ? first : nil
        }) { XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .missingWinner) }

        // X25519 clamps low bits: valid alternative private bytes may
        // derive the same public key, but a changed canonical record is
        // still not the stable record originally observed.
        var clamped = Data(repeating: 7, count: 32)
        clamped[0] = 6
        XCTAssertEqual(try derive(clamped), receipt.candidatePublicKey)
        var alias: Data?
        _ = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { alias },
            generateCandidate: { clamped }, derivePublicKey: derive,
            insertIfAbsent: { alias = $0; return .inserted })
        XCTAssertNotEqual(first, alias)
        reads = 0
        XCTAssertThrowsError(try recover {
            reads += 1
            return reads == 1 ? first : alias
        }) { XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .candidateChanged) }
        for bad in [active, binding.serverPublicKey, "invalid"] {
            XCTAssertThrowsError(try IdentityRotationStagePolicy.recover(binding: binding,
                expectedCandidatePublicKey: bad,
                readActivePublicKey: { XCTFail("read active"); return active },
                readStage: { XCTFail("read stage"); return first }, derivePublicKey: derive)) {
                    XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .invalidBinding)
            }
        }
    }

    func testStageRetryRejectsVanishingWinnerWithoutGenerating() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var stored: Data?
        _ = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { stored },
            generateCandidate: { Data(repeating: 7, count: 32) }, derivePublicKey: derive,
            insertIfAbsent: { stored = $0; return .inserted })
        var reads = 0
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: {
                reads += 1; return reads == 1 ? stored : nil
            }, generateCandidate: { XCTFail("generated"); return Data() },
            derivePublicKey: derive, insertIfAbsent: { _ in XCTFail("inserted"); return .inserted })) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .missingWinner)
            }
    }

    func testReservedTransactionRejectedBeforeAnyStoreAccess() throws {
        let binding = IdentityRotationStagePolicy.Binding(
            transactionID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!,
            serverPublicKey: key(42), activePublicKey: key(7))
        XCTAssertThrowsError(try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { XCTFail("read active"); return "" },
            readStage: { XCTFail("read stage"); return nil },
            generateCandidate: { XCTFail("generated"); return Data() },
            derivePublicKey: derive, insertIfAbsent: { _ in XCTFail("inserted"); return .inserted })) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .invalidBinding)
            }
        XCTAssertThrowsError(try IdentityRotationStagePolicy.recover(binding: binding,
            expectedCandidatePublicKey: key(9),
            readActivePublicKey: { XCTFail("read active"); return "" },
            readStage: { XCTFail("read stage"); return nil }, derivePublicKey: derive)) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .invalidBinding)
            }
    }

    func testDurableIntentExactWinnerAndRecovery() throws {
        let active = try derive(Data(repeating: 3, count: 32))
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: active)
        var stageBytes: Data?
        let stage = try IdentityRotationStagePolicy.stage(binding: binding,
            readActivePublicKey: { active }, readStage: { stageBytes },
            generateCandidate: { Data(repeating: 7, count: 32) }, derivePublicKey: derive,
            insertIfAbsent: { stageBytes = $0; return .inserted })
        let roster = IdentityRotationIntentPolicy.RosterBinding(epoch: UUID(), revision: 12, oldSlot: 3)
        let intent = IdentityRotationIntentPolicy.Intent(binding: binding, roster: roster,
            candidatePublicKey: stage.candidatePublicKey)
        var stored: Data?
        var inserts = 0
        func recoverStage(_ candidate: String) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.recover(binding: binding, expectedCandidatePublicKey: candidate,
                readActivePublicKey: { active }, readStage: { stageBytes }, derivePublicKey: derive)
        }
        func persist(_ value: IdentityRotationIntentPolicy.Intent) throws -> IdentityRotationIntentPolicy.Intent {
            try IdentityRotationIntentPolicy.persist(value, readIntent: { stored }, recoverStage: recoverStage,
                insertIfAbsent: { inserts += 1; stored = $0; return .inserted })
        }
        XCTAssertEqual(try persist(intent), intent)
        XCTAssertEqual(try persist(intent), intent)
        XCTAssertEqual(inserts, 1)
        let original = stored
        XCTAssertEqual(try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { stored }, recoverStage: recoverStage), intent)
        XCTAssertThrowsError(try persist(.init(binding: binding,
            roster: .init(epoch: roster.epoch, revision: roster.revision, oldSlot: 4),
            candidatePublicKey: stage.candidatePublicKey))) {
                XCTAssertEqual($0 as? IdentityRotationIntentPolicy.Failure, .conflict)
            }
        XCTAssertEqual(stored, original)
        XCTAssertThrowsError(try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { Data("invalid".utf8) }, recoverStage: recoverStage)) {
                XCTAssertEqual($0 as? IdentityRotationIntentPolicy.Failure, .invalidRecord)
            }
        var reads = 0
        XCTAssertThrowsError(try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { reads += 1; return reads == 1 ? stored : Data("changed".utf8) },
            recoverStage: recoverStage)) {
                XCTAssertEqual($0 as? IdentityRotationIntentPolicy.Failure, .changedIntent)
            }
        stageBytes = nil
        XCTAssertThrowsError(try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { stored }, recoverStage: recoverStage)) {
                XCTAssertEqual($0 as? IdentityRotationStagePolicy.StageError, .missingWinner)
            }
        XCTAssertEqual(inserts, 1)
        XCTAssertEqual(stored, original)
    }


    func testOrdinaryStartupRejectsAnyRotationRecordOrStoreError() throws {
        for stagePresent in [false, true] {
            for intentPresent in [false, true] {
                if stagePresent || intentPresent {
                    XCTAssertThrowsError(try IdentityRotationIntentPolicy.requireClearForStartup(
                        stageExists: { stagePresent }, intentExists: { intentPresent })) {
                        XCTAssertEqual($0 as? IdentityRotationIntentPolicy.StartupFailure, .pendingRotation)
                    }
                } else {
                    XCTAssertNoThrow(try IdentityRotationIntentPolicy.requireClearForStartup(
                        stageExists: { false }, intentExists: { false }))
                }
            }
        }
        struct StoreUnavailable: Error {}
        XCTAssertThrowsError(try IdentityRotationIntentPolicy.requireClearForStartup(
            stageExists: { throw StoreUnavailable() }, intentExists: { XCTFail("continued"); return false })) {
            XCTAssertTrue($0 is StoreUnavailable)
        }
        XCTAssertThrowsError(try IdentityRotationIntentPolicy.requireClearForStartup(
            stageExists: { false }, intentExists: { throw StoreUnavailable() })) {
            XCTAssertTrue($0 is StoreUnavailable)
        }
    }


    private func dispatchIntent() -> IdentityRotationIntentPolicy.Intent {
        .init(binding: .init(transactionID: UUID(), serverPublicKey: key(42), activePublicKey: key(3)),
              roster: .init(epoch: UUID(), revision: 12, oldSlot: 3), candidatePublicKey: key(7))
    }

    func testDispatchReservationIsSingleUseAndRecoveryIsReadOnly() throws {
        let intent = dispatchIntent()
        var stored: Data?
        var inserts = 0
        func reserve() throws {
            try IdentityRotationDispatchPolicy.reserve(intent, recoverIntent: { intent },
                readReservation: { stored }, insertIfAbsent: { inserts += 1; stored = $0; return .inserted })
        }
        try reserve()
        let exact = stored
        XCTAssertThrowsError(try reserve()) {
            XCTAssertEqual($0 as? IdentityRotationDispatchPolicy.Failure, .alreadyReserved)
        }
        try IdentityRotationDispatchPolicy.recover(intent, recoverIntent: { intent }, readReservation: { stored })
        XCTAssertEqual(inserts, 1)
        XCTAssertEqual(stored, exact)
    }

    func testDispatchInterruptedInsertOrDuplicateNeverReauthorizes() throws {
        struct Interrupted: Error {}
        let intent = dispatchIntent()
        for ambiguous in [false, true] {
            var stored: Data?
            XCTAssertThrowsError(try IdentityRotationDispatchPolicy.reserve(intent,
                recoverIntent: { intent }, readReservation: { stored }, insertIfAbsent: {
                    stored = $0
                    if ambiguous { throw Interrupted() }
                    return .alreadyExists
                }))
            try IdentityRotationDispatchPolicy.recover(intent, recoverIntent: { intent }, readReservation: { stored })
            XCTAssertThrowsError(try IdentityRotationDispatchPolicy.reserve(intent,
                recoverIntent: { intent }, readReservation: { stored },
                insertIfAbsent: { _ in XCTFail("second insert"); return .inserted }))
        }
    }

    func testDispatchRejectsDriftMissingAndSubstitutedRecord() throws {
        let intent = dispatchIntent()
        let other = dispatchIntent()
        var stored: Data?
        try IdentityRotationDispatchPolicy.reserve(intent, recoverIntent: { intent },
            readReservation: { stored }, insertIfAbsent: { stored = $0; return .inserted })
        let exact = try XCTUnwrap(stored)
        XCTAssertThrowsError(try IdentityRotationDispatchPolicy.recover(other,
            recoverIntent: { other }, readReservation: { exact }))
        XCTAssertThrowsError(try IdentityRotationDispatchPolicy.recover(intent,
            recoverIntent: { other }, readReservation: { exact }))
        for bad in [nil, Data(), Data(exact.dropLast()), Data(repeating: 0, count: 2049)] as [Data?] {
            XCTAssertThrowsError(try IdentityRotationDispatchPolicy.recover(intent,
                recoverIntent: { intent }, readReservation: { bad }))
        }
        var reads = 0
        XCTAssertThrowsError(try IdentityRotationDispatchPolicy.recover(intent,
            recoverIntent: { intent }, readReservation: {
                reads += 1
                return reads == 1 ? exact : nil
            }))
    }
}
