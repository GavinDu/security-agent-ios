import Foundation
import CryptoKit

/// Immutable one-shot reservation before a future native save submission.
/// Neither a reservation nor historical recovery proves OS submission,
/// callback completion, remote liveness, or permission to activate.
enum EnrollmentNativeDispatchPolicy {
    typealias Expected = MacEnrollmentAddressReceipt.Expected
    typealias Evidence = EnrollmentActivationIntentPolicy.HistoricalReservation
    enum Failure: Error, Equatable {
        case wrongContext, notBaseline, changedEvidence, missingDispatch, conflictingDispatch, alreadyReserved
    }
    private struct Record: Codable {
        let version: Int
        let dispatchID: UUID
        let binding: EnrollmentAddressBinding
        let activationIntentDigest: Data
        let journalDigest: Data
        let baselineDigest: String
        let candidateDigest: String
    }

    private static func canonical(expected: Expected, dispatchID: UUID, evidence: Evidence,
                                  journal: Data?) throws -> Data {
        guard dispatchID.uuidString != "00000000-0000-0000-0000-000000000000",
              evidence.binding == EnrollmentAddressBinding(serverPublicKey: expected.serverPublicKey,
                clientPublicKey: expected.clientPublicKey, requestID: expected.requestID,
                transactionID: expected.transactionID, rosterEpoch: expected.rosterEpoch,
                revision: expected.revision, slot: expected.slot),
              evidence.recordDigest.count == 32 else { throw Failure.wrongContext }
        let exactJournal = try EnrollmentNativeActivationJournalPolicy.verifyRecord(journal, evidence: evidence)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, dispatchID: dispatchID, binding: evidence.binding,
            activationIntentDigest: evidence.recordDigest, journalDigest: Data(SHA256.hash(data: exactJournal)),
            baselineDigest: evidence.baselineDigest, candidateDigest: evidence.candidateDigest))
        guard (1...4096).contains(bytes.count) else { throw Failure.conflictingDispatch }
        return bytes
    }

    /// Trusted live owner must independently verify fresh authorization and
    /// unique disconnected inventory. The fresh claim alone is insufficient.
    /// Under both local leases, reserve once even if native save is never
    /// reached; an ambiguous insert or duplicate cannot permit another send.
    static func reserve(claim: VerifiedEnrollmentReceiptPolicy.Claim, expected: Expected, dispatchID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readProfile: () throws -> ServerProfile?,
        readNative: () throws -> NativePreferenceCommitSnapshot?, readDispatch: () throws -> Data?,
        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        guard claim.matches(expected) else { throw Failure.wrongContext }
        try verifyOwner()
        let evidence = try readEvidence()
        let bytes = try canonical(expected: expected, dispatchID: dispatchID, evidence: evidence, journal: try readJournal())
        func check() throws {
            try verifyOwner()
            guard try readEvidence() == evidence,
                  try canonical(expected: expected, dispatchID: dispatchID, evidence: evidence, journal: try readJournal()) == bytes
                else { throw Failure.changedEvidence }
            guard EnrollmentNativeActivationJournalPolicy.observe(evidence, profile: try readProfile(),
                native: try readNative()) == .baselineBoth else { throw Failure.notBaseline }
            try verifyOwner()
            guard try readEvidence() == evidence,
                  try canonical(expected: expected, dispatchID: dispatchID, evidence: evidence, journal: try readJournal()) == bytes
                else { throw Failure.changedEvidence }
        }
        try check()
        if let existing = try readDispatch() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingDispatch
        }
        let result = try insertIfAbsent(bytes)
        try check()
        guard let stored = try readDispatch() else { throw Failure.missingDispatch }
        guard stored == bytes else { throw Failure.conflictingDispatch }
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Read-only proof that the exact dispatch reservation exists, not that
    /// a save was submitted or settled. Independent dispatch ID is required.
    /// No retry, repair, commit, activation or marker retirement.
    @discardableResult
    static func verifyHistorical(expected: Expected, dispatchID: UUID, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?) throws -> Data {
        guard let stored = try readDispatch() else { throw Failure.missingDispatch }
        let evidence = try readEvidence()
        guard (1...4096).contains(stored.count),
              try canonical(expected: expected, dispatchID: dispatchID, evidence: evidence, journal: try readJournal()) == stored,
              try readEvidence() == evidence, try readDispatch() == stored,
              try canonical(expected: expected, dispatchID: dispatchID, evidence: evidence, journal: try readJournal()) == stored,
              try readDispatch() == stored else { throw Failure.conflictingDispatch }
        return stored
    }
}

/// Durable one-shot reservation of the next public-profile write. No profile
/// publication or activation: a reservation can survive an interrupted insert.
/// Caller supplies independent live owner authorization and a unique, freshly
/// read disconnected native snapshot under both cooperating mutation leases.
enum EnrollmentPublicCommitReservationPolicy {
    typealias Expected = MacEnrollmentAddressReceipt.Expected
    typealias Evidence = EnrollmentActivationIntentPolicy.HistoricalReservation
    enum Failure: Error, Equatable {
        case wrongContext, notNativeCandidateOnly, changedEvidence, alreadyReserved, conflictingReservation
    }
    private struct Record: Codable {
        let version: Int
        let commitID: UUID
        let dispatchID: UUID
        let dispatchDigest: Data
        let activationIntentDigest: Data
        let binding: EnrollmentAddressBinding
        let baselineDigest: String
        let candidateDigest: String
    }

    static func reserve(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        guard commitID.uuidString != "00000000-0000-0000-0000-000000000000",
              commitID != dispatchID else { throw Failure.wrongContext }
        try verifyOwner()
        let evidence = try readEvidence()
        func dispatchBytes() throws -> Data {
            try EnrollmentNativeDispatchPolicy.verifyHistorical(expected: expected, dispatchID: dispatchID,
                readEvidence: {
                    guard try readEvidence() == evidence else { throw Failure.changedEvidence }
                    return evidence
                }, readJournal: readJournal, readDispatch: readDispatch)
        }
        let dispatch = try dispatchBytes()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, commitID: commitID, dispatchID: dispatchID,
            dispatchDigest: Data(SHA256.hash(data: dispatch)), activationIntentDigest: evidence.recordDigest,
            binding: evidence.binding, baselineDigest: evidence.baselineDigest, candidateDigest: evidence.candidateDigest))
        guard (1...4096).contains(bytes.count) else { throw Failure.conflictingReservation }
        func check() throws {
            try verifyOwner()
            guard try dispatchBytes() == dispatch else { throw Failure.changedEvidence }
            guard EnrollmentNativeActivationJournalPolicy.observe(evidence, profile: try readProfile(),
                native: try readNative()) == .nativeCandidateOnly else { throw Failure.notNativeCandidateOnly }
            try verifyOwner()
            guard try dispatchBytes() == dispatch else { throw Failure.changedEvidence }
        }
        try check()
        if let existing = try readRecord() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingReservation
        }
        try check()
        try verifyOwner()
        let result = try insertIfAbsent(bytes)
        try check()
        guard try readRecord() == bytes else { throw Failure.conflictingReservation }
        try verifyOwner()
        guard result == .inserted else { throw Failure.alreadyReserved }
    }
}
