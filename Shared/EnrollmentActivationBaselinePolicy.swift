import Foundation

/// Device-only custody of the original public profile before native mutation.
/// The record is not authority: every recovery reconstructs the independently
/// scoped signed activation intent using the original bytes and current pin.
/// No secrets, native writes, rollback, activation or record retirement here.
enum EnrollmentActivationBaselinePolicy {
    typealias Evidence = EnrollmentActivationIntentPolicy.HistoricalReservation
    enum Failure: Error, Equatable {
        case missing, malformed, changed, notBaseline, alreadyReserved
    }
    private struct Record: Codable {
        let version: Int
        let originalProfile: ServerProfile
        let activationIntentDigest: Data
    }

    private static func canonical(profile: ServerProfile, evidence: Evidence) throws -> Data {
        guard profile.nativeBindingVersion == 2, profile.routeMode == .split,
              !profile.onDemand, profile.requiredPSK == nil, profile.enrollmentAddress == nil,
              profile.endpoint == evidence.endpoint,
              profile.publicKey == evidence.binding.serverPublicKey,
              try profile.publicProfileDigest() == evidence.baselineDigest,
              evidence.recordDigest.count == 32 else { throw Failure.notBaseline }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, originalProfile: profile,
            activationIntentDigest: evidence.recordDigest))
        guard (1...4096).contains(bytes.count) else { throw Failure.malformed }
        return bytes
    }

    /// Under both local mutation leases and trusted disconnected owner.
    /// Require exact unchanged V2 profile AND fresh native baseline before
    /// and after insertion. Duplicate/ambiguous insert is recovery-only.
    static func reserve(verifyOwner: () throws -> Void,
        readProfile: () throws -> ServerProfile?, readNative: () throws -> NativePreferenceCommitSnapshot?,
        readEvidence: (ServerProfile) throws -> Evidence, readRecord: () throws -> Data?,
        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        try verifyOwner()
        guard let original = try readProfile() else { throw Failure.notBaseline }
        let evidence = try readEvidence(original)
        let bytes = try canonical(profile: original, evidence: evidence)
        func check() throws {
            try verifyOwner()
            guard try readEvidence(original) == evidence, try readProfile() == original,
                  EnrollmentNativeActivationJournalPolicy.observe(evidence, profile: original,
                    native: try readNative()) == .baselineBoth else { throw Failure.changed }
            try verifyOwner()
            guard try readEvidence(original) == evidence, try readProfile() == original
                else { throw Failure.changed }
        }
        try check()
        if let existing = try readRecord() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.changed
        }
        let result = try insertIfAbsent(bytes)
        try check()
        guard try readRecord() == bytes else { throw Failure.changed }
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Current App Group and native profiles may be missing or changed.
    /// Trusted evidence closure must use independently expected context and
    /// baseline digest (never values decoded from this custody record).
    /// Return historical evidence only, no write permission or fresh claim.
    static func recover(readRecord: () throws -> Data?,
        readEvidence: (ServerProfile) throws -> Evidence) throws -> Evidence {
        guard let stored = try readRecord() else { throw Failure.missing }
        guard (1...4096).contains(stored.count),
              let record = try? JSONDecoder().decode(Record.self, from: stored),
              record.version == 1 else { throw Failure.malformed }
        let evidence = try readEvidence(record.originalProfile)
        guard try canonical(profile: record.originalProfile, evidence: evidence) == stored,
              try readRecord() == stored,
              try readEvidence(record.originalProfile) == evidence,
              try readRecord() == stored else { throw Failure.changed }
        return evidence
    }
}

 
/// Fresh-only orchestration under one cooperating mutation lease. Every
/// completed or ambiguous insertion leaves a recovery-only marker; never
/// roll back, retry a partial chain, or use historical evidence as a grant.
enum EnrollmentFreshPreparationPolicy {
    enum Failure: Error, Equatable { case occupied, changedEvidence }

    static func prepare(verifyOwner: () throws -> Void, recordsAreAbsent: () throws -> Bool,
                        reserveIntent: () throws -> Void, reserveBaseline: () throws -> Void,
                        reserveJournal: () throws -> Void, verifyPrepared: () throws -> Void) throws {
        try verifyOwner()
        guard try recordsAreAbsent() else { throw Failure.occupied }
        try verifyOwner()
        try reserveIntent()
        try verifyOwner()
        try reserveBaseline()
        try verifyOwner()
        try reserveJournal()
        try verifyOwner()
        try verifyPrepared()
        try verifyOwner()
    }
}
