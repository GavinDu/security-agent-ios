import Foundation
import CryptoKit

/// Write-ahead reservation for a future native address activation. Never
/// writes preferences, starts the tunnel, or grants a new remote operation.
/// Recovery is limited to the unchanged pre-write baseline in this slice.
enum EnrollmentActivationIntentPolicy {
    typealias Expected = MacEnrollmentAddressReceipt.Expected
    enum Failure: Error, Equatable {
        case missingEvidence, changedEvidence, wrongContext, changedBaseline
        case alreadyReserved, conflictingReservation, missingReservation
    }

    private struct Record: Codable {
        let version: Int
        let binding: EnrollmentAddressBinding
        let daemonGeneration: UUID
        let signingPin: Data
        let ownerIntentDigest: Data
        let claimDigest: Data
        let baselineDigest: String
        let candidateDigest: String
    }

    struct HistoricalReservation: Equatable {
        let binding: EnrollmentAddressBinding
        let baselineDigest: String
        let candidateDigest: String
        let endpoint: String
        let recordDigest: Data
        fileprivate init(binding: EnrollmentAddressBinding, baselineDigest: String, candidateDigest: String,
                         endpoint: String, recordDigest: Data) {
            self.endpoint = endpoint
            self.recordDigest = recordDigest
            self.binding = binding
            self.baselineDigest = baselineDigest
            self.candidateDigest = candidateDigest
        }
    }

    /// Reconstruct historical evidence from an independently known original
    /// profile; this function makes no assertion about current OS state.
    private static func canonical(expected: Expected, generation: UUID, baselineDigest: String,
        profile: ServerProfile, readPin: () throws -> Data, readIntent: () throws -> Data?,
        readClaim: () throws -> Data?) throws -> (Data, HistoricalReservation) {
        guard profile.publicKey == expected.serverPublicKey, profile.routeMode == .split,
              !profile.onDemand, profile.requiredPSK == nil, profile.enrollmentAddress == nil,
              try profile.publicProfileDigest() == baselineDigest
            else { throw Failure.changedBaseline }
        let pin = try readPin()
        guard let intent = try readIntent(), let claim = try readClaim() else { throw Failure.missingEvidence }
        let recovered = try EnrollmentOwnerIntentPolicy.recoverClaim(scope: .init(requestID: expected.requestID,
            serverPublicKey: expected.serverPublicKey, clientPublicKey: expected.clientPublicKey),
            readPin: { guard try readPin() == pin else { throw Failure.changedEvidence }; return pin },
            readIntent: { guard try readIntent() == intent else { throw Failure.changedEvidence }; return intent },
            readClaim: { guard try readClaim() == claim else { throw Failure.changedEvidence }; return claim })
        guard recovered.intent.expected == expected, recovered.intent.daemonGeneration == generation
            else { throw Failure.wrongContext }
        let binding = EnrollmentAddressBinding(serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.clientPublicKey, requestID: expected.requestID,
            transactionID: expected.transactionID, rosterEpoch: expected.rosterEpoch,
            revision: expected.revision, slot: expected.slot)
        var candidate = profile
        candidate.enrollmentAddress = binding
        let candidateDigest = try candidate.publicProfileDigest()
        let record = Record(version: 1, binding: binding, daemonGeneration: generation, signingPin: pin,
            ownerIntentDigest: Data(SHA256.hash(data: intent)), claimDigest: Data(SHA256.hash(data: claim)),
            baselineDigest: baselineDigest, candidateDigest: candidateDigest)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(record)
        guard (1...4096).contains(bytes.count) else { throw Failure.wrongContext }
        guard try readPin() == pin, try readIntent() == intent, try readClaim() == claim
            else { throw Failure.changedEvidence }
        return (bytes, HistoricalReservation(binding: binding, baselineDigest: baselineDigest,
            candidateDigest: candidateDigest, endpoint: profile.endpoint, recordDigest: Data(SHA256.hash(data: bytes))))
    }

    private static func snapshot(expected: Expected, generation: UUID, baselineDigest: String,
        readProfile: () throws -> ServerProfile, readNative: () throws -> [String: Any]?,
        readPin: () throws -> Data, readIntent: () throws -> Data?, readClaim: () throws -> Data?)
        throws -> (Data, HistoricalReservation) {
        let profile = try readProfile()
        guard NativeProfileBindingPolicy.allowsStart(metadata: try readNative(), profileDigest: baselineDigest)
            else { throw Failure.changedBaseline }
        let first = try canonical(expected: expected, generation: generation, baselineDigest: baselineDigest,
            profile: profile, readPin: readPin, readIntent: readIntent, readClaim: readClaim)
        guard try readProfile() == profile,
              NativeProfileBindingPolicy.allowsStart(metadata: try readNative(), profileDigest: baselineDigest)
            else { throw Failure.changedBaseline }
        guard try canonical(expected: expected, generation: generation, baselineDigest: baselineDigest,
            profile: profile, readPin: readPin, readIntent: readIntent, readClaim: readClaim).0 == first.0
            else { throw Failure.changedEvidence }
        return first
    }

    /// Historical only: independently known original profile and expected
    /// digest are required even when either current store has changed.
    /// Never derives context from the stored record or authorizes a write.
    static func recoverHistorical(expected: Expected, generation: UUID, baselineDigest: String,
        originalProfile: ServerProfile, readPin: () throws -> Data, readIntent: () throws -> Data?,
        readClaim: () throws -> Data?, readReservation: () throws -> Data?) throws -> HistoricalReservation {
        guard let stored = try readReservation() else { throw Failure.missingReservation }
        guard (1...4096).contains(stored.count) else { throw Failure.conflictingReservation }
        let (bytes, evidence) = try canonical(expected: expected, generation: generation,
            baselineDigest: baselineDigest, profile: originalProfile, readPin: readPin,
            readIntent: readIntent, readClaim: readClaim)
        guard bytes == stored, try readReservation() == stored else { throw Failure.conflictingReservation }
        return evidence
    }

    /// Trusted owner supplies a freshly verified native baseline and
    /// independent authorization. All closures synchronous under the local
    /// mutation lease; no network or asynchronous native calls here.
    static func reserve(claim: VerifiedEnrollmentReceiptPolicy.Claim, expected: Expected,
        generation: UUID, baselineDigest: String, readProfile: () throws -> ServerProfile,
        readNative: () throws -> [String: Any]?, readPin: () throws -> Data,
        readIntent: () throws -> Data?, readClaim: () throws -> Data?,
        readReservation: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult)
        throws {
        guard claim.matches(expected) else { throw Failure.wrongContext }
        func current() throws -> Data {
            try snapshot(expected: expected, generation: generation, baselineDigest: baselineDigest,
                readProfile: readProfile, readNative: readNative, readPin: readPin,
                readIntent: readIntent, readClaim: readClaim).0
        }
        let bytes = try current()
        if let existing = try readReservation() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingReservation
        }
        guard try current() == bytes else { throw Failure.changedEvidence }
        let result = try insertIfAbsent(bytes)
        guard try current() == bytes else { throw Failure.changedEvidence }
        guard let stored = try readReservation() else { throw Failure.missingReservation }
        guard stored == bytes else { throw Failure.conflictingReservation }
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Recompute canonical record from independently known context, not
    /// from the reservation itself. Read-only, no fresh claim or activation.
    static func recover(expected: Expected, generation: UUID, baselineDigest: String,
        readProfile: () throws -> ServerProfile, readNative: () throws -> [String: Any]?,
        readPin: () throws -> Data, readIntent: () throws -> Data?, readClaim: () throws -> Data?,
        readReservation: () throws -> Data?) throws -> HistoricalReservation {
        guard let stored = try readReservation() else { throw Failure.missingReservation }
        guard (1...4096).contains(stored.count) else { throw Failure.conflictingReservation }
        let (bytes, evidence) = try snapshot(expected: expected, generation: generation,
            baselineDigest: baselineDigest, readProfile: readProfile, readNative: readNative,
            readPin: readPin, readIntent: readIntent, readClaim: readClaim)
        guard bytes == stored, try readReservation() == stored else { throw Failure.conflictingReservation }
        return evidence
    }
}
