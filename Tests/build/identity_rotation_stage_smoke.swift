import Foundation

@main
struct IdentityRotationStageSmoke {
    static func main() throws {
        func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }
        // Deterministic fake derivation isolates the store/transaction policy.
        // CryptoKit derivation is exercised by native XCTest.
        func derive(_ data: Data) -> String { data.base64EncodedString() }
        let binding = IdentityRotationStagePolicy.Binding(transactionID: UUID(),
            serverPublicKey: key(42), activePublicKey: key(3))
        var stored: Data?
        var inserts = 0
        func stage(_ request: IdentityRotationStagePolicy.Binding) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.stage(binding: request, readActivePublicKey: { key(3) },
                readStage: { stored }, generateCandidate: { Data(repeating: 7, count: 32) },
                derivePublicKey: derive, insertIfAbsent: { bytes in inserts += 1; stored = bytes; return .inserted })
        }
        let first = try stage(binding)
        let retry = try stage(binding)
        precondition(first == retry && inserts == 1 && first.candidatePublicKey == key(7))
        do {
            _ = try stage(.init(transactionID: UUID(), serverPublicKey: key(42), activePublicKey: key(3)))
            preconditionFailure("different transaction adopted")
        } catch IdentityRotationStagePolicy.StageError.conflict {}
        let recovered = try IdentityRotationStagePolicy.recover(binding: binding,
            expectedCandidatePublicKey: first.candidatePublicKey,
            readActivePublicKey: { key(3) }, readStage: { stored }, derivePublicKey: derive)
        precondition(recovered == first && inserts == 1)
        do {
            _ = try IdentityRotationStagePolicy.recover(binding: binding,
                expectedCandidatePublicKey: first.candidatePublicKey,
                readActivePublicKey: { key(3) }, readStage: { nil }, derivePublicKey: derive)
            preconditionFailure("missing recovery accepted")
        } catch IdentityRotationStagePolicy.StageError.missingWinner {}
        do {
            _ = try IdentityRotationStagePolicy.recover(binding: binding,
                expectedCandidatePublicKey: key(11), readActivePublicKey: { key(3) },
                readStage: { stored }, derivePublicKey: derive)
            preconditionFailure("different intended candidate accepted")
        } catch IdentityRotationStagePolicy.StageError.candidateChanged {}
        var recoveryReads = 0
        do {
            _ = try IdentityRotationStagePolicy.recover(binding: binding,
                expectedCandidatePublicKey: first.candidatePublicKey, readActivePublicKey: { key(3) },
                readStage: { recoveryReads += 1; return recoveryReads == 1 ? stored : nil },
                derivePublicKey: derive)
            preconditionFailure("disappearing stage accepted")
        } catch IdentityRotationStagePolicy.StageError.missingWinner {}
        // Public intent persists the exact stage winner, roster version and
        // old slot before any remote dispatch. No secret bytes in the record.
        let roster = IdentityRotationIntentPolicy.RosterBinding(epoch: UUID(), revision: 7, oldSlot: 2)
        let intent = IdentityRotationIntentPolicy.Intent(binding: binding, roster: roster,
            candidatePublicKey: first.candidatePublicKey)
        var durable: Data?
        var intentInserts = 0
        func exactStage(_ candidate: String) throws -> IdentityRotationStagePolicy.Receipt {
            try IdentityRotationStagePolicy.recover(binding: binding, expectedCandidatePublicKey: candidate,
                readActivePublicKey: { key(3) }, readStage: { stored }, derivePublicKey: derive)
        }
        func persist(_ value: IdentityRotationIntentPolicy.Intent) throws -> IdentityRotationIntentPolicy.Intent {
            try IdentityRotationIntentPolicy.persist(value, readIntent: { durable }, recoverStage: exactStage,
                insertIfAbsent: { intentInserts += 1; durable = $0; return .inserted })
        }
        let saved = try persist(intent)
        let retried = try persist(intent)
        precondition(saved == intent && retried == intent && intentInserts == 1)
        let restarted = try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { durable }, recoverStage: exactStage)
        precondition(restarted == intent && intentInserts == 1)
        let publicRecord = String(decoding: durable!, as: UTF8.self)
        precondition(!publicRecord.contains("PrivateKey") && !publicRecord.contains("candidatePrivateKey"))
        let otherRoster = IdentityRotationIntentPolicy.RosterBinding(epoch: roster.epoch, revision: 8, oldSlot: 2)
        do {
            _ = try IdentityRotationIntentPolicy.recover(binding: binding, roster: otherRoster,
                readIntent: { durable }, recoverStage: exactStage)
            preconditionFailure("stale roster accepted")
        } catch IdentityRotationIntentPolicy.Failure.conflict {}
        do {
            _ = try persist(.init(binding: binding, roster: roster, candidatePublicKey: key(11)))
            preconditionFailure("substituted intended candidate accepted")
        } catch IdentityRotationIntentPolicy.Failure.conflict {}
        var intentReads = 0
        do {
            _ = try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
                readIntent: { intentReads += 1; return intentReads == 1 ? durable : nil }, recoverStage: exactStage)
            preconditionFailure("vanishing intent accepted")
        } catch IdentityRotationIntentPolicy.Failure.missingIntent {}
        do {
            _ = try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
                readIntent: { durable }, recoverStage: { _ in .init(binding: binding, candidatePublicKey: key(11)) })
            preconditionFailure("different staged candidate accepted")
        } catch IdentityRotationIntentPolicy.Failure.candidateMismatch {}
        precondition(intentInserts == 1)
        // Exercise the exact persisted intent and stage through the new
        // local dispatch reservation boundary, not just a canned value.
        func recoverExactIntent() throws -> IdentityRotationIntentPolicy.Intent {
            try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
                readIntent: { durable }, recoverStage: exactStage)
        }
        var reservation: Data?
        var dispatchInserts = 0
        func reserveDispatch() throws {
            try IdentityRotationDispatchPolicy.reserve(intent, recoverIntent: recoverExactIntent,
                readReservation: { reservation }, insertIfAbsent: {
                    dispatchInserts += 1; reservation = $0; return .inserted
                })
        }
        try reserveDispatch()
        do {
            try reserveDispatch()
            preconditionFailure("duplicate dispatch reservation")
        } catch IdentityRotationDispatchPolicy.Failure.alreadyReserved {}
        try IdentityRotationDispatchPolicy.recover(intent, recoverIntent: recoverExactIntent,
            readReservation: { reservation })
        precondition(dispatchInserts == 1)
        let exactReservation = reservation
        reservation = nil
        do {
            try IdentityRotationDispatchPolicy.recover(intent, recoverIntent: recoverExactIntent,
                readReservation: { reservation })
            preconditionFailure("missing dispatch reservation accepted")
        } catch IdentityRotationDispatchPolicy.Failure.missingReadback {}
        reservation = exactReservation
        let exactIntent = durable
        durable = nil
        do {
            try IdentityRotationDispatchPolicy.recover(intent, recoverIntent: recoverExactIntent,
                readReservation: { reservation })
            preconditionFailure("dispatch recovery without durable intent")
        } catch IdentityRotationIntentPolicy.Failure.missingIntent {}
        durable = exactIntent
        precondition(dispatchInserts == 1)
        for stagePresent in [false, true] {
            for intentPresent in [false, true] {
                do {
                    try IdentityRotationIntentPolicy.requireClearForStartup(stageExists: { stagePresent },
                        intentExists: { intentPresent })
                    precondition(!stagePresent && !intentPresent)
                } catch IdentityRotationIntentPolicy.StartupFailure.pendingRotation {
                    precondition(stagePresent || intentPresent)
                }
            }
        }
        let zero = IdentityRotationStagePolicy.Binding(
            transactionID: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!,
            serverPublicKey: key(42), activePublicKey: key(3))
        do { _ = try stage(zero); preconditionFailure("reserved transaction accepted") }
        catch IdentityRotationStagePolicy.StageError.invalidBinding {}
        precondition(inserts == 1)
        stored = Data("corrupt".utf8)
        do { _ = try stage(binding); preconditionFailure("corrupt stage adopted") }
        catch IdentityRotationStagePolicy.StageError.invalidRecord {}
        precondition(inserts == 1)
        do {
            _ = try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { key(3) },
                readStage: { nil }, generateCandidate: { Data(repeating: 3, count: 32) },
                derivePublicKey: derive, insertIfAbsent: { _ in preconditionFailure("same identity inserted") })
            preconditionFailure("same identity accepted")
        } catch IdentityRotationStagePolicy.StageError.invalidRecord {}
        stored = nil
        var current = key(3)
        do {
            _ = try IdentityRotationStagePolicy.stage(binding: binding, readActivePublicKey: { current },
                readStage: { stored }, generateCandidate: { Data(repeating: 7, count: 32) },
                derivePublicKey: derive, insertIfAbsent: { bytes in
                    stored = bytes; current = key(11); return .inserted
                })
            preconditionFailure("stale active key received a receipt")
        } catch IdentityRotationStagePolicy.StageError.activeChanged {}
        precondition(stored != nil)
        print("Identity rotation insert-only staging and binding policy passed")
    }
}
