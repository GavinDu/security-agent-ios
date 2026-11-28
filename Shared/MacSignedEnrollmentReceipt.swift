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
        guard let value = parseCanonical(bytes),
              (try? VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: value.receiptBytes,
                  signature: value.signature, trust: trust)) != nil else { return nil }
        return value
    }

    /// The client receives the opaque verified value, not a bare receipt.
    /// Parse before pin lookup/crypto; do not derive trust from wire fields.
    static func verifyWire(_ bytes: Data, trust: VerifiedEnrollmentReceiptPolicy.TrustContext)
        throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        guard let value = parseCanonical(bytes) else {
            throw VerifiedEnrollmentReceiptPolicy.ClaimError.invalidReceipt
        }
        return try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: value.receiptBytes,
            signature: value.signature, trust: trust)
    }

    private static func parseCanonical(_ bytes: Data) -> Self? {
        guard (1...maxWireBytes).contains(bytes.count),
              let wire = try? JSONDecoder().decode(WireRecord.self, from: bytes),
              wire.version == 1, wire.signature.count == 64,
              (1...MacEnrollmentAddressReceipt.maxBytes).contains(wire.receiptBytes.count)
              else { return nil }
        let value = Self(receiptBytes: wire.receiptBytes, signature: wire.signature)
        return value.canonicalWireBytes() == bytes ? value : nil
    }

    static func expected(_ receipt: MacEnrollmentAddressReceipt) -> MacEnrollmentAddressReceipt.Expected {
        .init(requestID: receipt.requestID, transactionID: receipt.transactionID,
              serverPublicKey: receipt.serverPublicKey, clientPublicKey: receipt.clientPublicKey,
              rosterEpoch: receipt.rosterEpoch, revision: receipt.revision, slot: receipt.slot)
    }

    static func make(receipt: MacEnrollmentAddressReceipt, signature: Data,
                     expectedSigner: Data) throws -> Self {
        guard let canonical = receipt.canonicalBytes() else { throw VerifiedEnrollmentReceiptPolicy.ClaimError.invalidReceipt }
        // This is a local self-check only. The receiving client must derive
        // its expected context independently, not from the receipt.
        _ = try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: canonical, signature: signature,
            trust: .init(signingPublicKey: expectedSigner, expected: expected(receipt)))
        return Self(receiptBytes: canonical, signature: signature)
    }
}

