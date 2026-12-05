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
        let evidence = try Policy.recoverClaim(scope: scope, readPin: { pin },
            readIntent: { intent }, readClaim: { claim })
        XCTAssertEqual(evidence.intent.daemonGeneration, generation)
        XCTAssertEqual(evidence.evidence.transactionID, expected.transactionID)
        XCTAssertEqual(evidence.evidence.reservation.slot, expected.slot)
        XCTAssertThrowsError(try Policy.recoverClaim(scope: scope, readPin: { pin },
            readIntent: { nil }, readClaim: { XCTFail("claim read without intent"); return claim }))
        XCTAssertThrowsError(try Policy.recoverClaim(scope: scope, readPin: { pin },
            readIntent: { intent }, readClaim: { nil })) {
            XCTAssertEqual($0 as? VerifiedEnrollmentReceiptPolicy.ClaimError, .missingReadback)
        }
        var claimReads = 0
        XCTAssertThrowsError(try Policy.recoverClaim(scope: scope, readPin: { pin },
            readIntent: { intent }, readClaim: {
                claimReads += 1
                return claimReads == 1 ? claim : Data([0])
            })) {
            XCTAssertEqual($0 as? VerifiedEnrollmentReceiptPolicy.ClaimError, .conflictingClaim)
        }
        var sawClaim = false
        XCTAssertThrowsError(try Policy.recoverClaim(scope: scope, readPin: { pin },
            readIntent: { sawClaim ? Data([0]) : intent },
            readClaim: { sawClaim = true; return claim })) {
            XCTAssertEqual($0 as? Policy.Failure, .conflictingIntent)
        }
        sawClaim = false
        XCTAssertThrowsError(try Policy.recoverClaim(scope: scope, readPin: {
            sawClaim ? Data(repeating: 1, count: 32) : pin
        }, readIntent: { intent }, readClaim: { sawClaim = true; return claim })) {
            XCTAssertEqual($0 as? Policy.Failure, .pinChanged)
        }
        let wrongScope = Policy.Scope(requestID: UUID(), serverPublicKey: scope.serverPublicKey,
            clientPublicKey: scope.clientPublicKey)
        XCTAssertThrowsError(try Policy.recoverClaim(scope: wrongScope, readPin: { pin },
            readIntent: { intent }, readClaim: { XCTFail("claim read for wrong scope"); return claim }))
        XCTAssertThrowsError(try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {},
            readClaim: { claim }, insertIfAbsent: { _ in XCTFail("reclaim"); return .inserted }))
    }

    func testActivationIntentExactReservationAndReadOnlyRecovery() throws {
        typealias A = EnrollmentActivationIntentPolicy
        let (expected, _, generation, _) = fixture()
        let signer = Curve25519.Signing.PrivateKey(), pin = signer.publicKey.rawRepresentation
        var intent: Data?, claimBytes: Data?, reservation: Data?
        _ = try Policy.persist(expected: expected, daemonGeneration: generation,
            readPin: { pin }, readIntent: { intent }, insertIfAbsent: { intent = $0 })
        let object: [String: Any] = ["version": 1, "kind": "enrollment-committed",
            "requestID": expected.requestID.uuidString, "transactionID": expected.transactionID.uuidString,
            "serverPublicKey": expected.serverPublicKey, "clientPublicKey": expected.clientPublicKey,
            "rosterEpoch": expected.rosterEpoch.uuidString, "revision": expected.revision, "slot": Int(expected.slot)]
        let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        let signature = try signer.signature(for: VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: bytes))
        let verified = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: bytes, signature: signature,
            trust: .init(signingPublicKey: pin, expected: expected))
        let claim = try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {}, readClaim: { claimBytes },
            insertIfAbsent: { claimBytes = $0; return .inserted })
        let profile = ServerProfile(publicKey: expected.serverPublicKey, endpoint: "home.example.org:51820")
        let digest = try profile.publicProfileDigest()
        let metadata = NativeProfileBindingPolicy.metadata(for: digest)
        var writes = 0
        enum Interrupted: Error { case write }
        func reserve(interrupted: Bool = false) throws {
            try A.reserve(claim: claim, expected: expected, generation: generation, baselineDigest: digest,
                readProfile: { profile }, readNative: { metadata }, readPin: { pin }, readIntent: { intent },
                readClaim: { claimBytes }, readReservation: { reservation }, insertIfAbsent: {
                    reservation = $0; writes += 1
                    if interrupted { throw Interrupted.write }
                    return .inserted
                })
        }
        func recover(gen: UUID, native: [String: Any]?) throws -> A.HistoricalReservation {
            try A.recover(expected: expected, generation: gen, baselineDigest: digest,
                readProfile: { profile }, readNative: { native }, readPin: { pin }, readIntent: { intent },
                readClaim: { claimBytes }, readReservation: { reservation })
        }
        XCTAssertThrowsError(try recover(gen: generation, native: metadata))
        try reserve()
        let historical = try recover(gen: generation, native: metadata)
        XCTAssertEqual(historical.binding.slot, expected.slot)
        XCTAssertNotEqual(historical.candidateDigest, digest)
        XCTAssertThrowsError(try reserve()) { XCTAssertEqual($0 as? A.Failure, .alreadyReserved) }
        XCTAssertEqual(writes, 1)
        XCTAssertThrowsError(try recover(gen: UUID(), native: metadata))
        XCTAssertThrowsError(try recover(gen: generation, native: nil))
        let exactReservation = reservation
        reservation = Data([0])
        XCTAssertThrowsError(try recover(gen: generation, native: metadata))
        reservation = exactReservation
        let exactClaim = claimBytes
        claimBytes = nil
        XCTAssertThrowsError(try recover(gen: generation, native: metadata))
        claimBytes = exactClaim
        reservation = nil // independent simulated interrupted attempt
        XCTAssertThrowsError(try reserve(interrupted: true))
        XCTAssertThrowsError(try reserve())
        XCTAssertEqual(try recover(gen: generation, native: metadata).binding, historical.binding)
        XCTAssertEqual(writes, 2)

        // Reconstruct the exact historical intent independently of the
        // current stores, then exercise native-first observation boundaries.
        typealias J = EnrollmentNativeActivationJournalPolicy
        func evidence() throws -> A.HistoricalReservation {
            try A.recoverHistorical(expected: expected, generation: generation,
                baselineDigest: digest, originalProfile: profile, readPin: { pin },
                readIntent: { intent }, readClaim: { claimBytes }, readReservation: { reservation })
        }
        var journal: Data?
        var shared: ServerProfile? = profile
        var candidate = profile
        candidate.enrollmentAddress = historical.binding
        func native(_ version: Int, _ digest: String) -> NativePreferenceCommitSnapshot {
            .init(providerBundleIdentifier: AgentConstants.tunnelBundleID,
                serverAddress: profile.endpoint, metadata: NativeProfileBindingPolicy.metadata(for: digest, version: version),
                isEnabled: true, isOnDemandEnabled: false, onDemandRuleCount: 0, onDemandUsesConnectRule: false)
        }
        var observed: NativePreferenceCommitSnapshot? = native(2, digest)
        typealias B = EnrollmentActivationBaselinePolicy
        var custody: Data?
        func capture(interrupted: Bool = false) throws {
            try B.reserve(verifyOwner: {}, readProfile: { shared }, readNative: { observed },
                readEvidence: { original in
                    try A.recoverHistorical(expected: expected, generation: generation,
                        baselineDigest: digest, originalProfile: original, readPin: { pin },
                        readIntent: { intent }, readClaim: { claimBytes }, readReservation: { reservation })
                }, readRecord: { custody }, insertIfAbsent: {
                    custody = $0
                    if interrupted { throw Interrupted.write }
                    return .inserted
                })
        }
        func capturedEvidence() throws -> A.HistoricalReservation {
            try B.recover(readRecord: { custody }, readEvidence: { original in
                try A.recoverHistorical(expected: expected, generation: generation,
                    baselineDigest: digest, originalProfile: original, readPin: { pin },
                    readIntent: { intent }, readClaim: { claimBytes }, readReservation: { reservation })
            })
        }
        XCTAssertThrowsError(try capturedEvidence())
        observed = native(4, historical.candidateDigest)
        XCTAssertThrowsError(try capture())
        XCTAssertNil(custody)
        observed = native(2, digest)
        XCTAssertThrowsError(try capture(interrupted: true))
        XCTAssertThrowsError(try capture()) { XCTAssertEqual($0 as? B.Failure, .alreadyReserved) }
        XCTAssertEqual(try capturedEvidence(), try evidence())
        let captured = custody
        custody = Data([0])
        XCTAssertThrowsError(try capturedEvidence())
        custody = captured
        shared = nil
        XCTAssertEqual(try capturedEvidence(), try evidence())
        shared = candidate
        XCTAssertEqual(try capturedEvidence(), try evidence())
        shared = profile
        func startJournal(interrupted: Bool = false) throws {
            try J.reserve(verifyOwner: {}, readEvidence: capturedEvidence, readProfile: { shared },
                readNative: { observed }, readJournal: { journal }, insertIfAbsent: {
                    journal = $0
                    if interrupted { throw Interrupted.write }
                    return .inserted
                })
        }
        func inspect() throws -> J.Observation {
            try J.recover(verifyOwner: {}, readEvidence: capturedEvidence, readProfile: { shared },
                readNative: { observed }, readJournal: { journal })
        }
        XCTAssertThrowsError(try inspect())
        XCTAssertThrowsError(try startJournal(interrupted: true))
        XCTAssertThrowsError(try startJournal()) { XCTAssertEqual($0 as? J.Failure, .alreadyReserved) }
        XCTAssertEqual(try inspect(), .baselineBoth)
        let before = journal
        journal = nil // independent attempt with an incorrect native baseline
        observed = native(4, historical.candidateDigest)
        XCTAssertThrowsError(try startJournal()) { XCTAssertEqual($0 as? J.Failure, .notBaseline) }
        XCTAssertNil(journal)
        journal = before
        observed = native(2, digest)

        // Fresh preparation composes the actual signed-record policies,
        // under one simulated owner scope, never reopens an interrupted chain.
        let savedReservation = reservation, savedCustody = custody, savedNativeJournal = journal
        var preparations: [String] = []
        var validPreparationOwner = true
        func prepareFresh(interruptBaseline: Bool = false, loseOwner: Bool = false) throws {
            try EnrollmentFreshPreparationPolicy.prepare(verifyOwner: {
                if !validPreparationOwner { throw Interrupted.write }
            }, recordsAreAbsent: { reservation == nil && custody == nil && journal == nil },
                reserveIntent: { try reserve(); preparations.append("intent") },
                reserveBaseline: {
                    try capture(interrupted: interruptBaseline)
                    preparations.append("baseline")
                    if loseOwner { validPreparationOwner = false }
                }, reserveJournal: { try startJournal(); preparations.append("journal") },
                verifyPrepared: {
                    guard try inspect() == .baselineBoth else {
                        throw EnrollmentFreshPreparationPolicy.Failure.changedEvidence
                    }
                    preparations.append("verified")
                })
        }
        XCTAssertThrowsError(try prepareFresh()) // historical records never authorize a new dispatch
        reservation = nil; custody = nil; journal = nil
        validPreparationOwner = false
        XCTAssertThrowsError(try prepareFresh())
        XCTAssertNil(reservation)
        XCTAssertNil(custody)
        XCTAssertNil(journal)
        XCTAssertTrue(preparations.isEmpty)
        validPreparationOwner = true
        XCTAssertThrowsError(try prepareFresh(interruptBaseline: true))
        XCTAssertNotNil(reservation)
        XCTAssertNotNil(custody)
        XCTAssertNil(journal)
        XCTAssertThrowsError(try prepareFresh())
        XCTAssertEqual(preparations, ["intent"])
        reservation = nil; custody = nil; journal = nil; preparations = []
        XCTAssertThrowsError(try prepareFresh(loseOwner: true))
        XCTAssertNil(journal)
        XCTAssertEqual(preparations, ["intent", "baseline"])
        validPreparationOwner = true
        reservation = nil; custody = nil; journal = nil; preparations = []
        try prepareFresh()
        XCTAssertEqual(preparations, ["intent", "baseline", "journal", "verified"])
        XCTAssertThrowsError(try prepareFresh())
        reservation = savedReservation; custody = savedCustody; journal = savedNativeJournal

        typealias D = EnrollmentNativeDispatchPolicy
        let dispatchID = UUID()
        var dispatch: Data?
        var ownerValid = true
        func verifyOwner() throws {
            if !ownerValid { throw Interrupted.write }
        }
        func reserveDispatch(id: UUID, interrupted: Bool = false) throws {
            try D.reserve(claim: claim, expected: expected, dispatchID: id,
                verifyOwner: verifyOwner, readEvidence: capturedEvidence, readJournal: { journal },
                readProfile: { shared }, readNative: { observed }, readDispatch: { dispatch },
                insertIfAbsent: {
                    dispatch = $0
                    if interrupted { throw Interrupted.write }
                    return .inserted
                })
        }
        func verifyDispatch(id: UUID) throws {
            try D.verifyHistorical(expected: expected, dispatchID: id, readEvidence: capturedEvidence,
                readJournal: { journal }, readDispatch: { dispatch })
        }
        XCTAssertThrowsError(try verifyDispatch(id: dispatchID))
        ownerValid = false
        XCTAssertThrowsError(try reserveDispatch(id: dispatchID))
        XCTAssertNil(dispatch)
        ownerValid = true
        observed = native(4, historical.candidateDigest)
        XCTAssertThrowsError(try reserveDispatch(id: dispatchID))
        XCTAssertNil(dispatch)
        observed = native(2, digest)
        XCTAssertThrowsError(try reserveDispatch(id: dispatchID, interrupted: true))
        XCTAssertThrowsError(try reserveDispatch(id: dispatchID)) {
            XCTAssertEqual($0 as? D.Failure, .alreadyReserved)
        }
        XCTAssertThrowsError(try reserveDispatch(id: UUID())) {
            XCTAssertEqual($0 as? D.Failure, .conflictingDispatch)
        }
        try verifyDispatch(id: dispatchID)
        XCTAssertThrowsError(try verifyDispatch(id: UUID()))
        let exactDispatch = dispatch
        dispatch = Data([0])
        XCTAssertThrowsError(try verifyDispatch(id: dispatchID))
        dispatch = exactDispatch
        let savedJournal = journal
        journal = nil
        XCTAssertThrowsError(try verifyDispatch(id: dispatchID))
        journal = savedJournal
        observed = native(4, historical.candidateDigest)
        try verifyDispatch(id: dispatchID) // reservation only, not callback proof

        XCTAssertEqual(try inspect(), .nativeCandidateOnly)
        typealias C = EnrollmentPublicCommitReservationPolicy
        let commitID = UUID()
        var publicCommit: Data?
        var commitWrites = 0
        func reservePublic(id: UUID, dispatchIDToUse: UUID,
                           interrupted: Bool = false, driftAfterInsert: Bool = false) throws {
            try C.reserve(expected: expected, dispatchID: dispatchIDToUse, commitID: id,
                verifyOwner: verifyOwner, readEvidence: capturedEvidence, readJournal: { journal },
                readDispatch: { dispatch },
                readProfile: { shared }, readNative: { observed }, readRecord: { publicCommit },
                insertIfAbsent: {
                    publicCommit = $0; commitWrites += 1
                    if driftAfterInsert { observed = native(2, digest) }
                    if interrupted { throw Interrupted.write }
                    return .inserted
                })
        }
        XCTAssertThrowsError(try reservePublic(id: dispatchID, dispatchIDToUse: dispatchID))
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: UUID()))
        ownerValid = false
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID))
        ownerValid = true
        observed = native(2, digest)
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID))
        observed = native(4, historical.candidateDigest)
        shared = candidate
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID))
        shared = profile
        XCTAssertNil(publicCommit)
        XCTAssertEqual(commitWrites, 0)
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID, interrupted: true))
        XCTAssertNotNil(publicCommit)
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID)) {
            XCTAssertEqual($0 as? C.Failure, .alreadyReserved)
        }
        XCTAssertThrowsError(try reservePublic(id: UUID(), dispatchIDToUse: dispatchID)) {
            XCTAssertEqual($0 as? C.Failure, .conflictingReservation)
        }
        XCTAssertEqual(commitWrites, 1)
        publicCommit = nil // independent interrupted native readback attempt
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID, driftAfterInsert: true)) {
            XCTAssertEqual($0 as? C.Failure, .notNativeCandidateOnly)
        }
        XCTAssertNotNil(publicCommit)
        observed = native(4, historical.candidateDigest)
        XCTAssertThrowsError(try reservePublic(id: commitID, dispatchIDToUse: dispatchID))
        XCTAssertEqual(commitWrites, 2)
        publicCommit = nil // independent clean attempt
        try reservePublic(id: commitID, dispatchIDToUse: dispatchID)
        XCTAssertEqual(commitWrites, 3)
        XCTAssertEqual(shared, profile)

        // Actual publication is a distinct fresh one-shot operation, never
        // a replay of an existing reservation. Keep markers even on success.
        var profileWrites = 0
        var retainedAuthorization: C.WriteAuthorization?
        func publish(failAfterWrite: Bool = false, loseOwnerAfterWrite: Bool = false,
                     ignoreCapability: Bool = false, nativeDrift: Bool = false) throws {
            try C.commit(expected: expected, dispatchID: dispatchID, commitID: commitID,
                verifyOwner: verifyOwner, readEvidence: capturedEvidence, readJournal: { journal },
                readDispatch: { dispatch }, readProfile: { shared }, readNative: { observed },
                readRecord: { publicCommit }, insertIfAbsent: {
                    publicCommit = $0; commitWrites += 1; return .inserted
                }, write: { authorization in
                    retainedAuthorization = authorization
                    if ignoreCapability { return }
                    let pair = try authorization.consume()
                    XCTAssertEqual(pair.baseline, profile)
                    XCTAssertEqual(pair.candidate, candidate)
                    XCTAssertNotNil(publicCommit)
                    XCTAssertThrowsError(try authorization.consume())
                    shared = pair.candidate
                    profileWrites += 1
                    if nativeDrift { observed = native(2, digest) }
                    if loseOwnerAfterWrite { ownerValid = false }
                    if failAfterWrite { throw Interrupted.write }
                })
        }
        XCTAssertThrowsError(try publish()) // old reservation cannot write
        XCTAssertEqual(profileWrites, 0)
        publicCommit = nil // independent clean fixture
        XCTAssertThrowsError(try publish(failAfterWrite: true))
        XCTAssertNotNil(publicCommit)
        XCTAssertEqual(shared, candidate)
        XCTAssertThrowsError(try retainedAuthorization?.consume())
        XCTAssertThrowsError(try publish())
        XCTAssertEqual(profileWrites, 1)
        publicCommit = nil; shared = profile // independent owner-loss fixture
        XCTAssertThrowsError(try publish(loseOwnerAfterWrite: true))
        XCTAssertNotNil(publicCommit)
        ownerValid = true
        publicCommit = nil; shared = profile // independent unused-capability fixture
        XCTAssertThrowsError(try publish(ignoreCapability: true))
        XCTAssertNotNil(publicCommit)
        XCTAssertThrowsError(try retainedAuthorization?.consume())
        XCTAssertEqual(profileWrites, 2)
        publicCommit = nil; shared = profile // independent native drift fixture
        XCTAssertThrowsError(try publish(nativeDrift: true))
        XCTAssertNotNil(publicCommit)
        observed = native(4, historical.candidateDigest)
        publicCommit = nil; shared = profile // independent successful fixture
        try publish()
        XCTAssertEqual(profileWrites, 4)
        XCTAssertNotNil(publicCommit)
        XCTAssertEqual(shared, candidate)
        XCTAssertEqual(try inspect(), .candidateBoth)
        // Exact independent commitment recovery never replays the writer.
        func recoverPublic(id: UUID? = nil, dispatchToUse: UUID? = nil,
                           nativeRead: (() throws -> NativePreferenceCommitSnapshot?)? = nil)
            throws -> J.Observation {
            try C.recover(expected: expected, dispatchID: dispatchToUse ?? dispatchID, commitID: id ?? commitID,
                verifyOwner: verifyOwner, readEvidence: capturedEvidence, readJournal: { journal },
                readDispatch: { dispatch }, readProfile: { shared },
                readNative: nativeRead ?? { observed }, readRecord: { publicCommit })
        }
        let exactCommit = publicCommit
        let priorCommitWrites = commitWrites
        XCTAssertEqual(try recoverPublic(), .candidateBoth)
        XCTAssertThrowsError(try recoverPublic(id: UUID()))
        XCTAssertThrowsError(try recoverPublic(dispatchToUse: UUID()))
        XCTAssertThrowsError(try recoverPublic(id: dispatchID))
        publicCommit = nil
        XCTAssertThrowsError(try recoverPublic())
        publicCommit = Data([0])
        XCTAssertThrowsError(try recoverPublic())
        publicCommit = exactCommit
        shared = profile
        XCTAssertEqual(try recoverPublic(), .nativeCandidateOnly)
        observed = native(2, digest)
        XCTAssertEqual(try recoverPublic(), .inconsistent)
        shared = candidate
        observed = native(4, historical.candidateDigest)
        var recoveryLoads = 0
        XCTAssertEqual(try recoverPublic(nativeRead: {
            recoveryLoads += 1
            return recoveryLoads == 1 ? observed : native(2, digest)
        }), .inconsistent)
        XCTAssertThrowsError(try recoverPublic(nativeRead: {
            publicCommit = Data([0])
            return observed
        }))
        publicCommit = exactCommit
        ownerValid = false
        XCTAssertThrowsError(try recoverPublic())
        ownerValid = true
        XCTAssertEqual(try recoverPublic(), .candidateBoth)
        XCTAssertEqual(publicCommit, exactCommit)
        XCTAssertEqual(commitWrites, priorCommitWrites)
        XCTAssertEqual(profileWrites, 4)

        typealias T = EnrollmentTerminalObservationPolicy
        var terminal: Data?
        var terminalWrites = 0
        func candidateCommit() throws -> Data {
            try C.candidateCommitBytes(expected: expected, dispatchID: dispatchID, commitID: commitID,
                verifyOwner: verifyOwner, readEvidence: capturedEvidence, readJournal: { journal },
                readDispatch: { dispatch }, readProfile: { shared }, readNative: { observed },
                readRecord: { publicCommit })
        }
        func reserveTerminal(interrupt: Bool = false, drift: Bool = false) throws {
            try T.reserve(dispatchID: dispatchID, commitID: commitID, verifyOwner: verifyOwner,
                readCandidateCommit: candidateCommit, readRecord: { terminal }, insertIfAbsent: {
                    terminal = $0; terminalWrites += 1
                    if drift { shared = profile }
                    if interrupt { throw Interrupted.write }
                    return .inserted
                })
        }
        @discardableResult
        func recoverTerminal(id: UUID? = nil) throws -> T.VerifiedObservation {
            try T.recover(dispatchID: dispatchID, commitID: id ?? commitID, verifyOwner: verifyOwner,
                readCandidateCommit: candidateCommit, readRecord: { terminal })
        }
        XCTAssertThrowsError(try recoverTerminal())
        shared = profile
        XCTAssertThrowsError(try reserveTerminal())
        XCTAssertNil(terminal)
        shared = candidate
        ownerValid = false
        XCTAssertThrowsError(try reserveTerminal())
        XCTAssertNil(terminal)
        ownerValid = true
        XCTAssertThrowsError(try reserveTerminal(interrupt: true))
        XCTAssertNotNil(terminal)
        XCTAssertThrowsError(try reserveTerminal())
        try recoverTerminal() // historical observation only, not fresh success
        XCTAssertEqual(terminalWrites, 1)
        terminal = nil // independent drift fixture
        XCTAssertThrowsError(try reserveTerminal(drift: true))
        XCTAssertThrowsError(try recoverTerminal())
        shared = candidate
        terminal = nil // independent successful fixture
        try reserveTerminal()
        try recoverTerminal()
        XCTAssertThrowsError(try recoverTerminal(id: UUID()))
        let exactTerminal = terminal
        let exactObservation = try recoverTerminal()
        XCTAssertEqual(exactObservation.dispatchID, dispatchID)
        XCTAssertEqual(exactObservation.commitID, commitID)
        XCTAssertEqual(exactObservation.observationDigest, Data(SHA256.hash(data: try XCTUnwrap(exactTerminal))))
        var inspections = 0
        func inspectTerminal(_ body: (T.VerifiedObservation) throws -> Void) throws {
            try T.inspectUnderCustody(verifyOwner: verifyOwner,
                readObservation: { try recoverTerminal() }, inspect: body)
        }
        try inspectTerminal { value in
            inspections += 1
            XCTAssertEqual(value, exactObservation)
        }
        XCTAssertEqual(inspections, 1)
        XCTAssertThrowsError(try inspectTerminal { _ in shared = profile })
        shared = candidate
        XCTAssertThrowsError(try inspectTerminal { _ in terminal = Data([0]) })
        terminal = exactTerminal
        XCTAssertThrowsError(try inspectTerminal { _ in ownerValid = false })
        ownerValid = true
        XCTAssertThrowsError(try inspectTerminal { _ in throw Interrupted.write })
        XCTAssertEqual(try recoverTerminal(), exactObservation)
        XCTAssertEqual(terminalWrites, 3)
        terminal = Data([0])
        XCTAssertThrowsError(try recoverTerminal())
        terminal = exactTerminal
        publicCommit = Data([0])
        XCTAssertThrowsError(try recoverTerminal())
        publicCommit = exactCommit
        XCTAssertEqual(terminalWrites, 3)
        XCTAssertEqual(profileWrites, 4)
        var loads = 0
        let drift = try J.recover(verifyOwner: {}, readEvidence: capturedEvidence, readProfile: { shared },
            readNative: { loads += 1; return loads == 1 ? observed : native(2, digest) },
            readJournal: { journal })
        XCTAssertEqual(drift, .inconsistent)
        XCTAssertFalse(NativeProfileBindingPolicy.allowsStart(metadata: observed?.metadata,
            profileDigest: historical.candidateDigest, expectedVersion: 4))
        observed = native(2, digest)
        XCTAssertEqual(try inspect(), .inconsistent)
        observed = nil
        XCTAssertEqual(try inspect(), .inconsistent)
        shared = nil
        observed = native(4, historical.candidateDigest)
        XCTAssertEqual(try inspect(), .inconsistent)
        let originalJournal = journal
        journal = Data([0])
        XCTAssertThrowsError(try inspect())
        journal = originalJournal
        let originalReservation = reservation
        reservation = nil
        XCTAssertThrowsError(try inspect())
        reservation = originalReservation
    }
}
