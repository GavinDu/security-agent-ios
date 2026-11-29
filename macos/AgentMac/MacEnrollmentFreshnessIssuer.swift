import CryptoKit
import Foundation

/// Terminal result describes the owner-side write, not client verification.
enum MacFreshnessFinishDisposition: Equatable, Sendable {
    case delivered, refused, expired, quarantined, ambiguous
}

enum MacFreshnessAbortDisposition: Equatable, Sendable {
    case contained, quarantined, ambiguous
}

enum MacFreshnessAbortReason: Equatable, Sendable {
    case cancelled, invalidEvidence
}

enum MacFreshnessIssuanceResult: Equatable, Sendable {
    case busy, refused, cancelled
    case aborted(MacFreshnessAbortReason, MacFreshnessAbortDisposition)
    case finished(MacFreshnessFinishDisposition)
}

/// A distinct read-only owner contract: never expose generic mutation,
/// release or an arbitrary reply connection. A real implementation MUST
/// bind the exact authenticated challenge to its Rust FreshnessReply,
/// hold the process fence and signer lifecycle fence through completion.
/// An acquisition error must leave no usable reply; ambiguous acquisition
/// must remain contained. The nonthrowing terminal operations MUST consume
/// the reply exactly once, even when the caller's task is cancelled.
/// Uncertain evidence must quarantine; uncertain writes must never retry.
/// No live adapter or OS authorization is established by this protocol.
protocol MacEnrollmentFreshnessOwner: Sendable {
    func acquireFreshness(serverPublicKey: String, intent: MacPeerMutationIntent,
                          challenge: EnrollmentReceiptFreshnessSession.Challenge) async throws -> MacPeerMutationLease
    func initialInventory(lease: MacPeerMutationLease) async throws -> MacPeerMutationObservation
    /// The actual owner must independently revalidate genuine final evidence
    /// and the persisted signer, check cancellation and approval expiry,
    /// then use Rust finish_freshness_and_reply on the original connection.
    /// Return delivered only for completed bounded write; a lost ack or
    /// uncertain write is ambiguous, never authority to send again.
    func finishFreshness(lease: MacPeerMutationLease, finalRecord: MacPeerRosterRecord,
                         finalObservation: MacPeerMutationObservation, expectedSigner: Data,
                         signedPublicResponse: Data) async -> MacFreshnessFinishDisposition
    /// Discard the connection without a reply. Release only with exact
    /// no-write containment; otherwise quarantine. Must run on cancellation.
    func abortFreshness(lease: MacPeerMutationLease) async -> MacFreshnessAbortDisposition
}

/// No arbitrary grant bytes accepted for signing. Derive them from the
/// exact authorized challenge and current eligible durable receipt.
struct MacFreshEnrollmentEligibility {
    let receipt: MacEnrollmentAddressReceipt
    let grantBytes: Data

    private init(receipt: MacEnrollmentAddressReceipt, grantBytes: Data) {
        self.receipt = receipt
        self.grantBytes = grantBytes
    }

    static func current(record: MacPeerRosterRecord, lease: MacPeerMutationLease,
                        observation: MacPeerMutationObservation,
                        challenge: EnrollmentReceiptFreshnessSession.Challenge) -> Self? {
        guard let eligible = MacEnrollmentReceiptEligibility.current(
                  record: record, lease: lease, observation: observation),
              eligible.receipt.requestID == challenge.requestID,
              eligible.receipt.serverPublicKey == challenge.serverPublicKey,
              eligible.receipt.clientPublicKey == challenge.clientPublicKey else { return nil }
        let receipt = eligible.receipt
        let grant = EnrollmentFreshnessGrant(version: 1, nonce: challenge.nonce,
            requestID: receipt.requestID, transactionID: receipt.transactionID,
            serverPublicKey: receipt.serverPublicKey, clientPublicKey: receipt.clientPublicKey,
            rosterEpoch: receipt.rosterEpoch, revision: receipt.revision, slot: receipt.slot)
        guard let bytes = grant.canonicalBytes() else { return nil }
        return Self(receipt: receipt, grantBytes: bytes)
    }
}

/// Public-only signed pair. No private material, pin or authority inferred
/// from the envelope. Bounded component bytes, not a network framing layer.
struct MacFreshEnrollmentResponse: Equatable, Sendable {
    let grantBytes: Data
    let grantSignature: Data
    let receipt: MacSignedEnrollmentReceipt

    func canonicalWireBytes() -> Data? {
        EnrollmentFreshnessResponseWire(grantBytes: grantBytes, grantSignature: grantSignature,
            receiptBytes: receipt.receiptBytes, receiptSignature: receipt.signature).canonicalBytes()
    }
}

/// Read-only issuance under ONE challenge-bound authenticated replay lease.
/// No live owner, network listener or UI caller is provided. Never sign a
/// candidate returned from a released lease or infer authority from a nonce.
actor MacEnrollmentFreshnessIssuer {
    private let journal: MacPeerRosterJournal
    private let owner: any MacEnrollmentFreshnessOwner
    private let sign: (MacFreshEnrollmentEligibility, Data) throws -> MacFreshEnrollmentResponse
    private let readSigner: (String) throws -> Data
    private var busy = false

    init(journal: MacPeerRosterJournal, owner: any MacEnrollmentFreshnessOwner,
         sign: @escaping (MacFreshEnrollmentEligibility, Data) throws -> MacFreshEnrollmentResponse,
         readSigner: @escaping (String) throws -> Data) {
        self.journal = journal
        self.owner = owner
        self.sign = sign
        self.readSigner = readSigner
    }

    func issue(intent: MacPeerMutationIntent, challenge: EnrollmentReceiptFreshnessSession.Challenge,
               expectedSigner: Data) async -> MacFreshnessIssuanceResult {
        guard !busy else { return .busy }
        guard !Task.isCancelled else { return .cancelled }
        guard case let .enroll(requestID, _, client) = intent,
              requestID == challenge.requestID, client == challenge.clientPublicKey,
              challenge.serverPublicKey == journal.serverPublicKey,
              challenge.nonce.count == 32, challenge.nonce.contains(where: { $0 != 0 }),
              expectedSigner.count == 32,
              expectedSigner.contains(where: { $0 != 0 }),
              expectedSigner != Data(base64Encoded: client),
              expectedSigner != Data(base64Encoded: journal.serverPublicKey)
              else { return .refused }
        busy = true
        defer { busy = false }
        guard let lease = try? await owner.acquireFreshness(serverPublicKey: journal.serverPublicKey,
            intent: intent, challenge: challenge) else { return Task.isCancelled ? .cancelled : .refused }
        let prepared = await underLease(lease, intent: intent, challenge: challenge, expectedSigner: expectedSigner)
        guard let prepared, !Task.isCancelled else {
            let reason: MacFreshnessAbortReason = Task.isCancelled ? .cancelled : .invalidEvidence
            // Always settle containment after an acquired lease, including
            // cancellation. Never return signed bytes to an external sender.
            let disposition = await owner.abortFreshness(lease: lease)
            return .aborted(reason, disposition)
        }
        let disposition = await owner.finishFreshness(lease: lease, finalRecord: prepared.record,
            finalObservation: prepared.observation, expectedSigner: expectedSigner,
            signedPublicResponse: prepared.wire)
        // Cancellation after a write may be observable by the receiver.
        // Preserve the real terminal result, never claim no bytes were sent
        // or retry/abort an already-consumed reply handle.
        return .finished(disposition)
    }

    private struct Prepared {
        let record: MacPeerRosterRecord
        let observation: MacPeerMutationObservation
        let wire: Data
    }

    private func underLease(_ lease: MacPeerMutationLease, intent: MacPeerMutationIntent,
                            challenge: EnrollmentReceiptFreshnessSession.Challenge,
                            expectedSigner: Data) async -> Prepared? {
        guard lease.intent == intent, lease.serverPublicKey == journal.serverPublicKey,
              !Task.isCancelled, let record = try? journal.load(),
              let before = try? await owner.initialInventory(lease: lease),
              let eligible = MacFreshEnrollmentEligibility.current(record: record, lease: lease,
                  observation: before, challenge: challenge),
              let reread = try? journal.load(), reread == record,
              (try? readSigner(journal.serverPublicKey)) == expectedSigner,
              !Task.isCancelled,
              let response = try? sign(eligible, expectedSigner),
              response.grantBytes == eligible.grantBytes,
              response.grantSignature.count == 64,
              response.receipt.receiptBytes == eligible.receipt.canonicalBytes(),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: expectedSigner),
              key.isValidSignature(response.grantSignature,
                  for: EnrollmentFreshnessGrant.signingMessage(eligible.grantBytes)),
              key.isValidSignature(response.receipt.signature,
                  for: VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: response.receipt.receiptBytes)),
              !Task.isCancelled,
              let after = try? await owner.initialInventory(lease: lease),
              let final = try? journal.load(), final == record,
              let finalEligibility = MacFreshEnrollmentEligibility.current(record: final, lease: lease,
                  observation: after, challenge: challenge),
              finalEligibility.grantBytes == eligible.grantBytes,
              finalEligibility.receipt == eligible.receipt,
              (try? readSigner(journal.serverPublicKey)) == expectedSigner,
              let wire = response.canonicalWireBytes(),
              !Task.isCancelled else { return nil }
        return Prepared(record: final, observation: after, wire: wire)
    }
}
