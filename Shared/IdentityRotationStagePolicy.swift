import Foundation

/// Local staging only. A caller must authenticate the Mac and own the
/// rotation transaction before calling. No activation, dispatch, deletion,
/// handshake proof or revocation is implemented by this policy.
enum IdentityRotationStagePolicy {
    struct Binding: Codable, Equatable, Sendable {
        let transactionID: UUID
        let serverPublicKey: String
        let activePublicKey: String

        var isValid: Bool {
            transactionID.uuidString != "00000000-0000-0000-0000-000000000000" &&
            CanonicalWireGuardPublicKeyPolicy.accepts(serverPublicKey) &&
            CanonicalWireGuardPublicKeyPolicy.accepts(activePublicKey) &&
            serverPublicKey != activePublicKey
        }
    }

    struct Receipt: Equatable, Sendable {
        let binding: Binding
        let candidatePublicKey: String
    }

    private struct Record: Codable {
        let version: Int
        let binding: Binding
        let candidatePublicKey: String
        let candidatePrivateKey: Data
    }

    enum StageError: Error, Equatable { case invalidBinding, invalidRecord, conflict, missingWinner, activeChanged, candidateChanged }
    private static let maxBytes = 2048

    /// A single insert-only staging slot prevents multiple orphan candidates.
    /// Duplicate retry adopts the stored candidate for the same binding only.
    /// Never replace the active identity or return private bytes to the caller.
    static func stage(
        binding: Binding,
        readActivePublicKey: () throws -> String,
        readStage: () throws -> Data?,
        generateCandidate: () throws -> Data,
        derivePublicKey: (Data) throws -> String,
        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult
    ) throws -> Receipt {
        guard binding.isValid else { throw StageError.invalidBinding }
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }

        if let existing = try readStage() {
            return try verifyStable(existing, binding: binding, expectedCandidate: nil,
                                    readActivePublicKey: readActivePublicKey, readStage: readStage,
                                    derivePublicKey: derivePublicKey)
        }
        let candidate = try generateCandidate()
        guard WireGuardPrivateIdentityPolicy.accepts(candidate) else { throw StageError.invalidRecord }
        let publicKey = try derivePublicKey(candidate)
        guard CanonicalWireGuardPublicKeyPolicy.accepts(publicKey),
              publicKey != binding.activePublicKey, publicKey != binding.serverPublicKey else {
            throw StageError.invalidRecord
        }
        let record = Record(version: 1, binding: binding,
                            candidatePublicKey: publicKey, candidatePrivateKey: candidate)
        let encoded = try encode(record)
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }
        _ = try insertIfAbsent(encoded)
        // Read back on success AND duplicate. An absent or malformed winner
        // is not permission to overwrite or silently generate another key.
        guard let winner = try readStage() else { throw StageError.missingWinner }
        return try verifyStable(winner, binding: binding, expectedCandidate: nil,
                                readActivePublicKey: readActivePublicKey, readStage: readStage,
                                derivePublicKey: derivePublicKey)
    }

    /// Read-only recovery after the authenticated owner has recorded the
    /// exact candidate public key in its durable intent. Do not adopt a
    /// different candidate merely because it has the same transaction ID.
    /// A pre-intent interrupted insert belongs to stage retry, never to
    /// post-intent recovery or dispatch. No private bytes are returned.
    static func recover(binding: Binding, expectedCandidatePublicKey: String,
                        readActivePublicKey: () throws -> String,
                        readStage: () throws -> Data?,
                        derivePublicKey: (Data) throws -> String) throws -> Receipt {
        guard binding.isValid,
              CanonicalWireGuardPublicKeyPolicy.accepts(expectedCandidatePublicKey),
              expectedCandidatePublicKey != binding.activePublicKey,
              expectedCandidatePublicKey != binding.serverPublicKey else {
            throw StageError.invalidBinding
        }
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }
        guard let existing = try readStage() else { throw StageError.missingWinner }
        return try verifyStable(existing, binding: binding, expectedCandidate: expectedCandidatePublicKey,
                                readActivePublicKey: readActivePublicKey, readStage: readStage,
                                derivePublicKey: derivePublicKey)
    }

    /// Compare complete canonical bytes, not merely derived public key:
    /// X25519 clamping can map distinct private bytes to the same key.
    /// Repeated reads detect observed drift, not atomicity; the caller
    /// still must own the cross-process identity/profile fence.
    private static func verifyStable(_ data: Data, binding: Binding, expectedCandidate: String?,
                                     readActivePublicKey: () throws -> String,
                                     readStage: () throws -> Data?,
                                     derivePublicKey: (Data) throws -> String) throws -> Receipt {
        let receipt = try verify(data, binding: binding, readActivePublicKey: readActivePublicKey,
                                 derivePublicKey: derivePublicKey)
        if let expectedCandidate, receipt.candidatePublicKey != expectedCandidate {
            throw StageError.candidateChanged
        }
        guard let after = try readStage() else { throw StageError.missingWinner }
        guard after == data else { throw StageError.candidateChanged }
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }
        return receipt
    }

    private static func verify(_ data: Data, binding: Binding,
                               readActivePublicKey: () throws -> String,
                               derivePublicKey: (Data) throws -> String) throws -> Receipt {
        guard data.count > 0, data.count <= maxBytes,
              let record = try? JSONDecoder().decode(Record.self, from: data),
              record.version == 1, record.binding.isValid,
              try encode(record) == data,
              WireGuardPrivateIdentityPolicy.accepts(record.candidatePrivateKey),
              CanonicalWireGuardPublicKeyPolicy.accepts(record.candidatePublicKey),
              record.candidatePublicKey != record.binding.activePublicKey,
              record.candidatePublicKey != record.binding.serverPublicKey,
              try derivePublicKey(record.candidatePrivateKey) == record.candidatePublicKey else {
            throw StageError.invalidRecord
        }
        guard record.binding == binding else { throw StageError.conflict }
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }
        return Receipt(binding: binding, candidatePublicKey: record.candidatePublicKey)
    }

    private static func encode(_ record: Record) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(record)
        guard bytes.count <= maxBytes else { throw StageError.invalidRecord }
        return bytes
    }
}
