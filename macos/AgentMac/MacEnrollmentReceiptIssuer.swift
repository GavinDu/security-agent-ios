import Foundation

/// Bounded public transport payload. Contains no trust pin. Receiving bytes
/// never authorizes a profile; client verifies against independent context.
struct MacSignedEnrollmentReceipt: Equatable, Sendable {
    let receiptBytes: Data
    let signature: Data

    private init(receiptBytes: Data, signature: Data) {
        self.receiptBytes = receiptBytes
        self.signature = signature
    }

    private struct WireRecord: Codable {
        let version: Int
        let receiptBytes: Data
        let signature: Data
    }

    static let maxWireBytes = 4096

    func canonicalWireBytes() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let bytes = try? encoder.encode(WireRecord(version: 1, receiptBytes: receiptBytes, signature: signature)),
              (1...Self.maxWireBytes).contains(bytes.count) else { return nil }
        return bytes
    }

    /// Parses only an untrusted public envelope and checks canonical bytes.
    /// Trust and expected transaction must be independently supplied.
    static func decodeUntrusted(_ bytes: Data, trust: VerifiedEnrollmentReceiptPolicy.TrustContext) -> Self? {
        guard (1...maxWireBytes).contains(bytes.count),
              let wire = try? JSONDecoder().decode(WireRecord.self, from: bytes),
              wire.version == 1, wire.signature.count == 64,
              (try? VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: wire.receiptBytes,
                  signature: wire.signature, trust: trust)) != nil else { return nil }
        let value = Self(receiptBytes: wire.receiptBytes, signature: wire.signature)
        return value.canonicalWireBytes() == bytes ? value : nil
    }

    fileprivate static func expected(_ receipt: MacEnrollmentAddressReceipt) -> MacEnrollmentAddressReceipt.Expected {
        .init(requestID: receipt.requestID, transactionID: receipt.transactionID,
              serverPublicKey: receipt.serverPublicKey, clientPublicKey: receipt.clientPublicKey,
              rosterEpoch: receipt.rosterEpoch, revision: receipt.revision, slot: receipt.slot)
    }

    static func make(receipt: MacEnrollmentAddressReceipt, signature: Data,
                     expectedSigner: Data) throws -> Self {
        guard let canonical = receipt.canonicalBytes() else { throw MacEnrollmentSignerPolicy.Failure.invalidReceipt }
        // This is a local self-check only. The receiving client must derive
        // its expected context independently, not from the receipt.
        _ = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: canonical, signature: signature,
            trust: .init(signingPublicKey: expectedSigner, expected: expected(receipt)))
        return Self(receiptBytes: canonical, signature: signature)
    }
}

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
