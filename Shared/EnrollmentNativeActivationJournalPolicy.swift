import Foundation

/// Immutable write-ahead marker for a future native-first activation.
/// An observed candidate in both stores is NOT a commit, live authorization,
/// proof of OS persistence, or permission to retire either Keychain marker.
enum EnrollmentNativeActivationJournalPolicy {
    typealias Reservation = EnrollmentActivationIntentPolicy.HistoricalReservation
    enum Failure: Error, Equatable {
        case notBaseline, changedEvidence, missingJournal, conflictingJournal, alreadyReserved
    }
    enum Observation: Equatable {
        case baselineBoth
        case nativeCandidateOnly
        case candidateBoth
        case inconsistent
    }

    private struct Record: Codable {
        let version: Int
        let binding: EnrollmentAddressBinding
        let activationIntentDigest: Data
        let baselineDigest: String
        let candidateDigest: String
    }

    private static func canonical(_ reservation: Reservation) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, binding: reservation.binding,
            activationIntentDigest: reservation.recordDigest, baselineDigest: reservation.baselineDigest,
            candidateDigest: reservation.candidateDigest))
        guard (1...4096).contains(bytes.count) else { throw Failure.conflictingJournal }
        return bytes
    }

    /// Validate exact immutable journal bytes against independently reconstructed
    /// evidence. Does not authorize a native write or imply current state.
    static func verifyRecord(_ record: Data?, evidence: Reservation) throws -> Data {
        guard let record else { throw Failure.missingJournal }
        guard (1...4096).contains(record.count), try canonical(evidence) == record
            else { throw Failure.conflictingJournal }
        return record
    }

    /// Classify exact freshly loaded stores, not callbacks or optimistic
    /// in-memory manager fields. V4 readback is deliberately distinct
    /// from NativeProfileBindingPolicy.allowsStart (which still denies V4).
    static func observe(_ reservation: Reservation, profile: ServerProfile?,
                        native: NativePreferenceCommitSnapshot?) -> Observation {
        guard let profile, let native,
              native.providerBundleIdentifier == AgentConstants.tunnelBundleID,
              native.serverAddress == reservation.endpoint, native.isEnabled,
              !native.isOnDemandEnabled, native.onDemandRuleCount == 0,
              let metadata = native.metadata, metadata.count == 2,
              let version = metadata["profileVersion"] as? Int,
              let digest = metadata["publicProfileDigest"] as? String,
              let profileDigest = try? profile.publicProfileDigest() else { return .inconsistent }
        let nativeBaseline = version == 2 && digest == reservation.baselineDigest
        let nativeCandidate = version == 4 && digest == reservation.candidateDigest
        let sharedBaseline = profile.nativeBindingVersion == 2 && profileDigest == reservation.baselineDigest
        let sharedCandidate = profile.nativeBindingVersion == 4 && profileDigest == reservation.candidateDigest &&
            profile.enrollmentAddress == reservation.binding
        switch (nativeBaseline, nativeCandidate, sharedBaseline, sharedCandidate) {
        case (true, false, true, false): return .baselineBoth
        case (false, true, true, false): return .nativeCandidateOnly
        case (false, true, false, true): return .candidateBoth
        default: return .inconsistent
        }
    }

    /// Caller holds cooperating leases and verifies a unique disconnected
    /// native inventory. No asynchronous I/O, native write or permit returned.
    static func reserve(verifyOwner: () throws -> Void, readEvidence: () throws -> Reservation,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readJournal: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        try verifyOwner()
        let evidence = try readEvidence()
        let bytes = try canonical(evidence)
        if let existing = try readJournal() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingJournal
        }
        func checkBaseline() throws {
            try verifyOwner()
            guard try readEvidence() == evidence else { throw Failure.changedEvidence }
            guard observe(evidence, profile: try readProfile(), native: try readNative()) == .baselineBoth
                else { throw Failure.notBaseline }
            try verifyOwner()
            guard try readEvidence() == evidence else { throw Failure.changedEvidence }
        }
        try checkBaseline()
        let result = try insertIfAbsent(bytes)
        try checkBaseline()
        guard let stored = try readJournal() else { throw Failure.missingJournal }
        guard stored == bytes else { throw Failure.conflictingJournal }
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Historical read-only observation after interruption. No retry,
    /// rollback, commit, marker deletion or activation authority is returned.
    static func recover(verifyOwner: () throws -> Void, readEvidence: () throws -> Reservation,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readJournal: () throws -> Data?) throws -> Observation {
        try verifyOwner()
        guard let stored = try readJournal() else { throw Failure.missingJournal }
        let evidence = try readEvidence()
        guard (1...4096).contains(stored.count), try canonical(evidence) == stored
            else { throw Failure.conflictingJournal }
        let first = observe(evidence, profile: try readProfile(), native: try readNative())
        try verifyOwner()
        guard try readEvidence() == evidence, try readJournal() == stored
            else { throw Failure.changedEvidence }
        let second = observe(evidence, profile: try readProfile(), native: try readNative())
        try verifyOwner()
        guard try readEvidence() == evidence, try readJournal() == stored
            else { throw Failure.changedEvidence }
        return first == second ? first : .inconsistent
    }
}
