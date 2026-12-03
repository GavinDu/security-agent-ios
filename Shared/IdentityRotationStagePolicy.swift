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

    /// Trusted synchronous native custody only. The caller holds the exact
    /// cooperative credential fence for the entire operation and must not
    /// copy the secret or perform blocking I/O. Swift Data is not a
    /// non-exportable key type; this is an internal trusted-code boundary.
    /// Recheck the full canonical bytes, not only the X25519 public key.
    static func withCandidateSecret(binding: Binding, expectedCandidatePublicKey: String,
        readActivePublicKey: () throws -> String, readStage: () throws -> Data?,
        derivePublicKey: (Data) throws -> String, verifyOwner: () throws -> Void,
        use: (Data) throws -> Void) throws {
        try verifyOwner()
        guard let frozen = try readStage() else { throw StageError.missingWinner }
        func stableRead() throws -> Data? {
            guard let actual = try readStage() else { throw StageError.missingWinner }
            guard actual == frozen else { throw StageError.candidateChanged }
            return actual
        }
        _ = try recover(binding: binding, expectedCandidatePublicKey: expectedCandidatePublicKey,
            readActivePublicKey: readActivePublicKey, readStage: stableRead, derivePublicKey: derivePublicKey)
        let record = try JSONDecoder().decode(Record.self, from: frozen)
        try verifyOwner()
        _ = try stableRead()
        guard try readActivePublicKey() == binding.activePublicKey else { throw StageError.activeChanged }
        try use(record.candidatePrivateKey)
        try verifyOwner()
        _ = try recover(binding: binding, expectedCandidatePublicKey: expectedCandidatePublicKey,
            readActivePublicKey: readActivePublicKey, readStage: stableRead, derivePublicKey: derivePublicKey)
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


/// Local public-only durable pre-dispatch intent. A future authenticated
/// owner supplies the exact independently verified old roster binding and
/// holds the cross-process fence. Persistence is not remote authorization,
/// dispatch, handshake evidence, activation or permission to revoke.
enum IdentityRotationIntentPolicy {
    struct RosterBinding: Codable, Equatable, Sendable {
        let epoch: UUID
        let revision: UInt64
        let oldSlot: UInt8

        var isValid: Bool {
            epoch.uuidString != "00000000-0000-0000-0000-000000000000" &&
            revision < UInt64.max && (2...254).contains(Int(oldSlot))
        }
    }

    struct Intent: Codable, Equatable, Sendable {
        let binding: IdentityRotationStagePolicy.Binding
        let roster: RosterBinding
        let candidatePublicKey: String

        var isValid: Bool {
            binding.isValid && roster.isValid &&
            CanonicalWireGuardPublicKeyPolicy.accepts(candidatePublicKey) &&
            candidatePublicKey != binding.activePublicKey &&
            candidatePublicKey != binding.serverPublicKey
        }
    }

    private struct Record: Codable {
        let version: Int
        let intent: Intent
    }
    enum Failure: Error, Equatable { case invalidIntent, invalidRecord, conflict, missingIntent, changedIntent, candidateMismatch }
    private static let maxBytes = 2048

    enum StartupFailure: Error, Equatable { case pendingRotation }

    /// Presence-only observations. Any stage or intent, even malformed,
    /// blocks ordinary startup. Store errors propagate, never become absence.
    /// Repeated observations are containment, not a cross-process fence.
    static func requireClearForStartup(stageExists: () throws -> Bool,
                                       intentExists: () throws -> Bool) throws {
        guard try !stageExists(), try !intentExists() else { throw StartupFailure.pendingRotation }
    }

    /// Insert only. A competing winner is accepted only if it matches
    /// the complete intended transaction, roster and exact staged candidate.
    /// An ambiguous insert failure must be recovered, never overwritten.
    static func persist(_ intent: Intent, readIntent: () throws -> Data?,
                        recoverStage: (String) throws -> IdentityRotationStagePolicy.Receipt,
                        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws -> Intent {
        guard intent.isValid else { throw Failure.invalidIntent }
        let bytes = try encode(.init(version: 1, intent: intent))
        if let existing = try readIntent() {
            guard try decode(existing) == intent else { throw Failure.conflict }
            return try stable(existing, intent: intent, readIntent: readIntent, recoverStage: recoverStage)
        }
        try verifyStage(intent, recoverStage: recoverStage)
        _ = try insertIfAbsent(bytes)
        guard let winner = try readIntent() else { throw Failure.missingIntent }
        guard try decode(winner) == intent else { throw Failure.conflict }
        return try stable(winner, intent: intent, readIntent: readIntent, recoverStage: recoverStage)
    }

    /// Recover the recorded candidate, never mint a new one. Binding and
    /// old roster must be supplied from the independently trusted owner,
    /// not inferred as authority from an untrusted wire response.
    static func recover(binding: IdentityRotationStagePolicy.Binding, roster: RosterBinding,
                        readIntent: () throws -> Data?,
                        recoverStage: (String) throws -> IdentityRotationStagePolicy.Receipt) throws -> Intent {
        guard binding.isValid, roster.isValid else { throw Failure.invalidIntent }
        guard let bytes = try readIntent() else { throw Failure.missingIntent }
        let intent = try decode(bytes)
        guard intent.binding == binding, intent.roster == roster else { throw Failure.conflict }
        return try stable(bytes, intent: intent, readIntent: readIntent, recoverStage: recoverStage)
    }

    private static func stable(_ bytes: Data, intent: Intent, readIntent: () throws -> Data?,
                               recoverStage: (String) throws -> IdentityRotationStagePolicy.Receipt) throws -> Intent {
        try verifyStage(intent, recoverStage: recoverStage)
        guard let after = try readIntent() else { throw Failure.missingIntent }
        guard after == bytes else { throw Failure.changedIntent }
        try verifyStage(intent, recoverStage: recoverStage)
        guard let final = try readIntent() else { throw Failure.missingIntent }
        guard final == bytes else { throw Failure.changedIntent }
        return intent
    }

    private static func verifyStage(_ intent: Intent,
                                    recoverStage: (String) throws -> IdentityRotationStagePolicy.Receipt) throws {
        let receipt = try recoverStage(intent.candidatePublicKey)
        guard receipt.binding == intent.binding, receipt.candidatePublicKey == intent.candidatePublicKey
        else { throw Failure.candidateMismatch }
    }

    private static func decode(_ bytes: Data) throws -> Intent {
        guard !bytes.isEmpty, bytes.count <= maxBytes,
              let record = try? JSONDecoder().decode(Record.self, from: bytes),
              record.version == 1, record.intent.isValid,
              try encode(record) == bytes else { throw Failure.invalidRecord }
        return record.intent
    }

    private static func encode(_ record: Record) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(record)
        guard bytes.count <= maxBytes else { throw Failure.invalidRecord }
        return bytes
    }
}


/// Insert-only local dispatch reservation. Presence means remote outcome
/// may be unknown, even if transmission never began. The trusted owner
/// must independently authenticate remote authorization and own its fence.
/// No network dispatch, key activation, rollback or deletion is provided.
enum IdentityRotationDispatchPolicy {
    typealias Intent = IdentityRotationIntentPolicy.Intent
    enum Failure: Error, Equatable {
        case invalidIntent, intentChanged, alreadyReserved, missingReadback, conflictingReservation
    }
    private struct Record: Codable {
        let version: Int
        let intent: Intent
    }
    private static func canonical(_ intent: Intent) throws -> Data {
        guard intent.isValid else { throw Failure.invalidIntent }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(Record(version: 1, intent: intent))
        guard (1...2048).contains(bytes.count) else { throw Failure.invalidIntent }
        return bytes
    }

    /// Only a new, exactly read-back insertion may return success.
    /// A duplicate or ambiguous insert is recovery-only, never a retry.
    static func reserve(_ expected: Intent,
                        recoverIntent: () throws -> Intent,
                        readReservation: () throws -> Data?,
                        insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult) throws {
        let bytes = try canonical(expected)
        guard try recoverIntent() == expected else { throw Failure.intentChanged }
        if let existing = try readReservation() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingReservation
        }
        guard try recoverIntent() == expected else { throw Failure.intentChanged }
        let result = try insertIfAbsent(bytes)
        try recover(expected, recoverIntent: recoverIntent, readReservation: readReservation)
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Read-only proof that the exact reservation exists, not evidence
    /// of remote outcome or permission to send again.
    static func recover(_ expected: Intent,
                        recoverIntent: () throws -> Intent,
                        readReservation: () throws -> Data?) throws {
        let bytes = try canonical(expected)
        guard try recoverIntent() == expected else { throw Failure.intentChanged }
        guard let existing = try readReservation() else { throw Failure.missingReadback }
        guard existing == bytes else { throw Failure.conflictingReservation }
        guard try recoverIntent() == expected else { throw Failure.intentChanged }
        guard let after = try readReservation() else { throw Failure.missingReadback }
        guard after == bytes else { throw Failure.conflictingReservation }
    }
}
