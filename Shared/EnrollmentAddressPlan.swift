import Foundation

/// Public, process-local proposal derived from a fresh opaque claim.
/// Not Codable, not a persisted profile marker, not current remote
/// liveness, not permission to write native preferences or install routes.
/// A future owner must fence the transaction and revalidate current
/// remote/Keychain/native state through durable activation.
struct EnrollmentAddressPlan {
    enum Failure: Error, Equatable {
        case wrongClaim, invalidReservation, invalidProfile, changedProfile, wrongIdentity
    }

    let requestID: UUID
    let transactionID: UUID
    let reservation: MacPeerAddressReservation
    private let serverPublicKey: String
    private let priorProfileDigest: String
    private let binding: EnrollmentAddressBinding

    private init(expected: MacEnrollmentAddressReceipt.Expected, digest: String) {
        requestID = expected.requestID
        transactionID = expected.transactionID
        reservation = .init(publicKey: expected.clientPublicKey, slot: expected.slot)
        serverPublicKey = expected.serverPublicKey
        priorProfileDigest = digest
        binding = .init(serverPublicKey: expected.serverPublicKey, clientPublicKey: expected.clientPublicKey,
            requestID: expected.requestID, transactionID: expected.transactionID,
            rosterEpoch: expected.rosterEpoch, revision: expected.revision, slot: expected.slot)
    }

    /// Legacy no-PSK split only. Independent expected context and exact
    /// verified native baseline supplied by the trusted transaction owner.
    /// A historical RecoveredEvidence cannot satisfy this signature.
    static func propose(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, profile: ServerProfile,
        activePublicKey: String, independentlyExpectedDigest: String,
        nativeMetadata: [String: Any]?) throws -> Self {
        guard claim.matches(expected), claim.requestID == expected.requestID,
              claim.transactionID == expected.transactionID,
              claim.reservation.publicKey == expected.clientPublicKey,
              claim.reservation.slot == expected.slot else { throw Failure.wrongClaim }
        guard (2...254).contains(Int(expected.slot)) else { throw Failure.invalidReservation }
        guard activePublicKey == expected.clientPublicKey else { throw Failure.wrongIdentity }
        guard profile.publicKey == expected.serverPublicKey, profile.routeMode == .split,
              !profile.onDemand, profile.requiredPSK == nil, profile.enrollmentAddress == nil else { throw Failure.invalidProfile }
        let digest = try profile.publicProfileDigest()
        guard digest == independentlyExpectedDigest,
              NativeProfileBindingPolicy.allowsStart(metadata: nativeMetadata,
                profileDigest: digest, expectedVersion: NativeProfileBindingPolicy.requiredVersion)
            else { throw Failure.changedProfile }
        return Self(expected: expected, digest: digest)
    }

    /// Build an in-memory V4 proposal only. No Keychain or preference
    /// write; ordinary persistence and native startup reject this version.
    func proposedProfile(profile: ServerProfile, activePublicKey: String,
                         nativeMetadata: [String: Any]?) throws -> ServerProfile {
        _ = try ipv4Address(profile: profile, activePublicKey: activePublicKey, nativeMetadata: nativeMetadata)
        var candidate = profile
        candidate.enrollmentAddress = binding
        return try candidate.validated()
    }

    /// Revalidate the exact profile and current derived public key before
    /// constructing native settings. No arbitrary address string or CIDR.
    func ipv4Address(profile: ServerProfile, activePublicKey: String,
                     nativeMetadata: [String: Any]?) throws -> String {
        guard activePublicKey == reservation.publicKey else { throw Failure.wrongIdentity }
        guard profile.publicKey == serverPublicKey, profile.routeMode == .split,
              !profile.onDemand, profile.requiredPSK == nil, profile.enrollmentAddress == nil else { throw Failure.invalidProfile }
        guard try profile.publicProfileDigest() == priorProfileDigest,
              NativeProfileBindingPolicy.allowsStart(metadata: nativeMetadata,
                profileDigest: priorProfileDigest, expectedVersion: NativeProfileBindingPolicy.requiredVersion)
            else { throw Failure.changedProfile }
        return "10.8.0.\(reservation.slot)"
    }
}
