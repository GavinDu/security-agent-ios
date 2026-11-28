import Foundation

/// Read-only exact replay issuance. The real owner must authenticate the
/// request and hold a cross-process exclusive lease through every capture
/// and signature operation. No live owner/transport/UI is wired here.
/// Returning signed bytes does not prove freshness after lease release.
actor MacEnrollmentReceiptIssuer {
    private let journal: MacPeerRosterJournal
    private let owner: any MacPeerMutationOwner
    private let sign: (MacEnrollmentReceiptEligibility, Data) throws -> MacSignedEnrollmentReceipt
    private var busy = false

    init(journal: MacPeerRosterJournal, owner: any MacPeerMutationOwner,
         sign: @escaping (MacEnrollmentReceiptEligibility, Data) throws -> MacSignedEnrollmentReceipt) {
        self.journal = journal
        self.owner = owner
        self.sign = sign
    }

    func issue(intent: MacPeerMutationIntent, expectedSigner: Data) async -> MacSignedEnrollmentReceipt? {
        guard !busy, !Task.isCancelled, case .enroll = intent else { return nil }
        busy = true
        defer { busy = false }
        guard let lease = try? await owner.acquire(serverPublicKey: journal.serverPublicKey, intent: intent)
              else { return nil }
        let signed = await underLease(lease, intent: intent, expectedSigner: expectedSigner)
        await owner.release(lease: lease)
        return Task.isCancelled ? nil : signed
    }

    private func underLease(_ lease: MacPeerMutationLease, intent: MacPeerMutationIntent,
                            expectedSigner: Data) async -> MacSignedEnrollmentReceipt? {
        guard lease.intent == intent, lease.serverPublicKey == journal.serverPublicKey,
              !Task.isCancelled, let record = try? journal.load(),
              let before = try? await owner.initialInventory(lease: lease),
              !Task.isCancelled, let eligible = MacEnrollmentReceiptEligibility.current(
                  record: record, lease: lease, observation: before),
              let reread = try? journal.load(), reread == record,
              let signed = try? sign(eligible, expectedSigner),
              signed.receiptBytes == eligible.receipt.canonicalBytes(),
              (try? VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: signed.receiptBytes,
                  signature: signed.signature, trust: .init(signingPublicKey: expectedSigner,
                    expected: MacSignedEnrollmentReceipt.expected(eligible.receipt)))) != nil,
              !Task.isCancelled,
              let after = try? await owner.initialInventory(lease: lease),
              let final = try? journal.load(), final == record,
              MacEnrollmentReceiptEligibility.current(record: final, lease: lease, observation: after) == eligible,
              !Task.isCancelled else { return nil }
        return signed
    }
}
