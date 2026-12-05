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

    private static func canonical(commitID: UUID, dispatchID: UUID, evidence: Evidence, dispatch: Data) throws -> Data {
        guard commitID.uuidString != "00000000-0000-0000-0000-000000000000",
              commitID != dispatchID else { throw Failure.wrongContext }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, commitID: commitID, dispatchID: dispatchID,
            dispatchDigest: Data(SHA256.hash(data: dispatch)), activationIntentDigest: evidence.recordDigest,
            binding: evidence.binding, baselineDigest: evidence.baselineDigest, candidateDigest: evidence.candidateDigest))
        guard (1...4096).contains(bytes.count) else { throw Failure.conflictingReservation }
        return bytes
    }

    /// Historical observation only. An exact record and stable candidate
    /// stores do not prove durable completion or authorize a second write.
    /// Caller retains both local leases and supplies independent IDs and
    /// freshly observed disconnected native inventory.
    static func recover(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?) throws -> EnrollmentNativeActivationJournalPolicy.Observation {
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
        let exact = try canonical(commitID: commitID, dispatchID: dispatchID, evidence: evidence, dispatch: dispatch)
        func check() throws {
            try verifyOwner()
            guard try dispatchBytes() == dispatch, try readRecord() == exact else {
                throw Failure.conflictingReservation
            }
            try verifyOwner()
        }
        try check()
        let first = EnrollmentNativeActivationJournalPolicy.observe(evidence,
            profile: try readProfile(), native: try readNative())
        try check()
        let second = EnrollmentNativeActivationJournalPolicy.observe(evidence,
            profile: try readProfile(), native: try readNative())
        try check()
        // A reservation could only be inserted with the native candidate.
        // Even an exact baseline pair is unexpected here, not retry authority.
        guard first == second, first != .baselineBoth else { return .inconsistent }
        return first
    }

    /// A synchronous, one-use capability, valid only inside the policy's
    /// write callback. Never a durable or replayable activation permit.
    final class WriteAuthorization {
        private let baseline: ServerProfile
        private let candidate: ServerProfile
        private var available = true
        fileprivate init(baseline: ServerProfile, candidate: ServerProfile) {
            self.baseline = baseline
            self.candidate = candidate
        }
        func consume() throws -> (baseline: ServerProfile, candidate: ServerProfile) {
            guard Thread.isMainThread, available else { throw Failure.changedEvidence }
            available = false
            return (baseline, candidate)
        }
        fileprivate var wasConsumed: Bool { !available }
        fileprivate func invalidate() { available = false }
    }

    static func reserve(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        try reserveAndMaybeWrite(expected: expected, dispatchID: dispatchID, commitID: commitID,
            verifyOwner: verifyOwner, readEvidence: readEvidence, readJournal: readJournal,
            readDispatch: readDispatch, readProfile: readProfile, readNative: readNative,
            readRecord: readRecord, insertIfAbsent: insertIfAbsent, write: nil)
    }

    /// Reserve and publish within one cooperating owner scope. A matching
    /// immediate readback is not durable OS/App Group completion. Keep all
    /// enrollment records, even on success, and never authorize activation.
    static func commit(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult,
        write: @escaping (WriteAuthorization) throws -> Void) throws {
        guard Thread.isMainThread else { throw Failure.changedEvidence }
        try reserveAndMaybeWrite(expected: expected, dispatchID: dispatchID, commitID: commitID,
            verifyOwner: verifyOwner, readEvidence: readEvidence, readJournal: readJournal,
            readDispatch: readDispatch, readProfile: readProfile, readNative: readNative,
            readRecord: readRecord, insertIfAbsent: insertIfAbsent, write: write)
    }

    private static func reserveAndMaybeWrite(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult,
        write: ((WriteAuthorization) throws -> Void)?) throws {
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
        let bytes = try canonical(commitID: commitID, dispatchID: dispatchID, evidence: evidence, dispatch: dispatch)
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
        guard let write else { return }

        // Reconstruct, never accept a candidate provided by an external
        // caller. An exact original V2 digest binds all public fields.
        guard let baseline = try readProfile(),
              baseline.nativeBindingVersion == NativeProfileBindingPolicy.requiredVersion,
              try baseline.publicProfileDigest() == evidence.baselineDigest else {
            throw Failure.notNativeCandidateOnly
        }
        var candidate = baseline
        candidate.enrollmentAddress = evidence.binding
        guard try candidate.publicProfileDigest() == evidence.candidateDigest else {
            throw Failure.changedEvidence
        }
        try check()
        guard try readRecord() == bytes, try readProfile() == baseline else {
            throw Failure.changedEvidence
        }
        try verifyOwner()
        let authorization = WriteAuthorization(baseline: baseline, candidate: candidate)
        do {
            defer { authorization.invalidate() }
            try write(authorization)
            guard authorization.wasConsumed else { throw Failure.changedEvidence }
        }
        try verifyOwner()
        guard try dispatchBytes() == dispatch, try readRecord() == bytes,
              try readProfile() == candidate,
              EnrollmentNativeActivationJournalPolicy.observe(evidence, profile: candidate,
                native: try readNative()) == .candidateBoth else { throw Failure.changedEvidence }
        try verifyOwner()
        guard try dispatchBytes() == dispatch, try readRecord() == bytes,
              try readProfile() == candidate,
              EnrollmentNativeActivationJournalPolicy.observe(evidence, profile: candidate,
                native: try readNative()) == .candidateBoth else { throw Failure.changedEvidence }
        try verifyOwner()
    }

    /// Exact public commitment bytes only after candidate-both observation.
    /// Freeze the persisted record across validation, not merely its digest.
    /// This is historical evidence, not a remotely authorized completion.
    static func candidateCommitBytes(expected: Expected, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readEvidence: () throws -> Evidence,
        readJournal: () throws -> Data?, readDispatch: () throws -> Data?,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readRecord: () throws -> Data?) throws -> Data {
        try verifyOwner()
        guard let exact = try readRecord() else { throw Failure.conflictingReservation }
        guard try recover(expected: expected, dispatchID: dispatchID, commitID: commitID,
            verifyOwner: verifyOwner, readEvidence: readEvidence, readJournal: readJournal,
            readDispatch: readDispatch, readProfile: readProfile, readNative: readNative,
            readRecord: {
                guard try readRecord() == exact else { throw Failure.conflictingReservation }
                return exact
            }) == .candidateBoth, try readRecord() == exact else { throw Failure.changedEvidence }
        try verifyOwner()
        guard try readRecord() == exact else { throw Failure.changedEvidence }
        return exact
    }
}

/// Persist a historical terminal observation after the independent native
/// reload. Not proof of App Group fsync, current remote authorization or
/// permission to delete any earlier marker, repair state or start VPN.
enum EnrollmentTerminalObservationPolicy {
    enum Failure: Error, Equatable { case invalidContext, changedEvidence, alreadyRecorded, missingRecord }
    private struct Record: Codable {
        let version: Int
        let dispatchID: UUID
        let commitID: UUID
        let publicCommitDigest: Data
    }

    private static func canonical(dispatchID: UUID, commitID: UUID, commit: Data) throws -> Data {
        let zero = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
        guard dispatchID != zero, commitID != zero, dispatchID != commitID,
              (1...4096).contains(commit.count) else { throw Failure.invalidContext }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(Record(version: 1, dispatchID: dispatchID, commitID: commitID,
            publicCommitDigest: Data(SHA256.hash(data: commit))))
    }

    /// Caller holds both credential leases. The candidate reader MUST
    /// revalidate the exact historical commitment and both current stores.
    /// Duplicate and uncertain insertions are recovery-only.
    static func reserve(dispatchID: UUID, commitID: UUID, verifyOwner: () throws -> Void,
        readCandidateCommit: () throws -> Data, readRecord: () throws -> Data?,
        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        try verifyOwner()
        let commit = try readCandidateCommit()
        let bytes = try canonical(dispatchID: dispatchID, commitID: commitID, commit: commit)
        if let existing = try readRecord() {
            throw existing == bytes ? Failure.alreadyRecorded : Failure.changedEvidence
        }
        try verifyOwner()
        guard try readCandidateCommit() == commit else { throw Failure.changedEvidence }
        try verifyOwner()
        let result = try insertIfAbsent(bytes)
        try verifyOwner()
        guard try readCandidateCommit() == commit, try readRecord() == bytes else { throw Failure.changedEvidence }
        try verifyOwner()
        guard try readRecord() == bytes else { throw Failure.changedEvidence }
        guard result == .inserted else { throw Failure.alreadyRecorded }
    }

    /// A historical observation can only be constructed after exact
    /// record recovery. It is public evidence, NOT a live lease or grant.
    struct VerifiedObservation: Equatable, Sendable {
        let dispatchID: UUID
        let commitID: UUID
        let observationDigest: Data

        fileprivate init(dispatchID: UUID, commitID: UUID, exactRecord: Data) {
            self.dispatchID = dispatchID
            self.commitID = commitID
            self.observationDigest = Data(SHA256.hash(data: exactRecord))
        }
    }

    /// Read-only restart observation with independently supplied exact
    /// scope. Do not infer scope from the stored record or return a grant.
    @discardableResult
    static func recover(dispatchID: UUID, commitID: UUID, verifyOwner: () throws -> Void,
        readCandidateCommit: () throws -> Data, readRecord: () throws -> Data?) throws -> VerifiedObservation {
        try verifyOwner()
        guard let stored = try readRecord() else { throw Failure.missingRecord }
        let commit = try readCandidateCommit()
        guard try canonical(dispatchID: dispatchID, commitID: commitID, commit: commit) == stored else {
            throw Failure.changedEvidence
        }
        try verifyOwner()
        guard try readCandidateCommit() == commit, try readRecord() == stored else { throw Failure.changedEvidence }
        try verifyOwner()
        guard try readRecord() == stored else { throw Failure.changedEvidence }
        try verifyOwner()
        return VerifiedObservation(dispatchID: dispatchID, commitID: commitID, exactRecord: stored)
    }

    /// Synchronous evidence inspection only. The real caller must hold
    /// both cooperative credential leases across this entire operation.
    /// Re-read exact native/public/Keychain evidence after inspection.
    /// No I/O dispatch, asynchronous continuation or activation authority.
    static func inspectUnderCustody(verifyOwner: () throws -> Void,
        readObservation: () throws -> VerifiedObservation,
        inspect: (VerifiedObservation) throws -> Void) throws {
        try verifyOwner()
        let initial = try readObservation()
        try verifyOwner()
        try inspect(initial)
        try verifyOwner()
        guard try readObservation() == initial else { throw Failure.changedEvidence }
        try verifyOwner()
    }
}
