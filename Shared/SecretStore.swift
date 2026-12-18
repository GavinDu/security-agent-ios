import CryptoKit
import Foundation
import Security

// This file is compiled into both the app and the packet tunnel.
// Do not add these values to providerConfiguration, UserDefaults or App Group files.
enum SharedKeychain {
    private static let service = "com.gavindu.securityagent.wireguard"
    private static let identityAccount = "iphone.privateKey"
    private static let pskAccount = "wireguard.preSharedKey"
    private static let boundPSKAccount = "wireguard.preSharedKey.bound.v1"
    private static let rotationStageAccount = "iphone.rotation.stage.v1"
    private static let rotationIntentAccount = "iphone.rotation.intent.v1"
    private static let rotationDispatchAccount = "iphone.rotation.dispatch.v1"
    private static let rotationOutcomeAccount = "iphone.rotation.outcome.v1"
    private static let pskStageAccount = "wireguard.preSharedKey.stage.v1"
    private static let pskInstallationEvidenceAccount = "wireguard.preSharedKey.installation-evidence.v1"
    private static let pskInstallationIntentAccount = "wireguard.preSharedKey.installation-intent.v1"
    private static let enrollmentActivationAccount = "wireguard.enrollment.activation-intent.v1"
    private static let enrollmentNativeJournalAccount = "wireguard.enrollment.native-activation-journal.v1"
    private static let enrollmentBaselineAccount = "wireguard.enrollment.activation-baseline.v1"
    private static let enrollmentNativeDispatchAccount = "wireguard.enrollment.native-dispatch.v1"
    private static let enrollmentPublicCommitAccount = "wireguard.enrollment.public-commit.v1"
    private static let enrollmentTerminalObservationAccount = "wireguard.enrollment.terminal-observation.v1"
    private static let importedCredentialAccountPrefix = "wireguard.imported-credential.v1."

    enum KeychainError: LocalizedError {
        case missingAccessGroup
        case missingSecret
        case invalidSecret
        case unboundPreSharedKey
        case pendingPSKProvisioning
        case pendingIdentityRotation
        case osStatus(OSStatus)

        var errorDescription: String? {
            switch self {
            case .missingAccessGroup: return "Shared Keychain entitlement is missing or unexpanded."
            case .missingSecret: return "WireGuard identity not found; open the app to pair."
            case .invalidSecret: return "Invalid or mismatched WireGuard key stored in Keychain."
            case .unboundPreSharedKey: return "Legacy preshared key is not bound to this peer. Authenticated reprovisioning is required; no automatic no-PSK fallback is permitted."
            case .pendingPSKProvisioning: return "Pending preshared key provisioning requires authenticated recovery before connecting."
            case .pendingIdentityRotation: return "Pending identity rotation requires authenticated recovery before connecting."
            case .osStatus(let status): return "Keychain error \(status)."
            }
        }
    }

    private static func accessGroup() -> String {
        // Apple permits iOS App Group identifiers to be used directly as
        // Keychain access groups. Both signed targets hold this entitlement.
        // Avoid relying on unresolved $(AppIdentifierPrefix) runtime strings.
        AgentConstants.appGroup
    }

    private static func query(_ account: String) throws -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup()
        ]
    }

    static func read(_ account: String) throws -> Data? {
        var q = try query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
        guard let data = item as? Data else { throw KeychainError.invalidSecret }
        return data
    }

    static func existingIdentity() throws -> Data {
        guard let secret = try read(identityAccount) else { throw KeychainError.missingSecret }
        // Reject even a correctly sized but zero-filled stored identity.
        // The FFI would reject it later; do not expose it to pairing first.
        guard WireGuardPrivateIdentityPolicy.accepts(secret) else {
            throw KeychainError.invalidSecret
        }
        return secret
    }

    static func createIdentityIfNeeded() throws -> Data {
        if let existing = try read(identityAccount) {
            // Present invalid Keychain material is not an absent identity:
            // fail closed rather than replacing an existing device key.
            guard WireGuardPrivateIdentityPolicy.accepts(existing) else {
                throw KeychainError.invalidSecret
            }
            return existing
        }
        // Existing identity reads need no mutation lease. For the missing
        // case, acquire before re-reading or generating; a racing winner
        // must be validated, not replaced. Never mint a replacement while
        // an unresolved credential transaction or PSK record exists.
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        if let existing = try read(identityAccount) {
            guard WireGuardPrivateIdentityPolicy.accepts(existing) else {
                throw KeychainError.invalidSecret
            }
            return existing
        }
        try requireCredentialStartupClear()
        guard try read(pskAccount) == nil, try read(boundPSKAccount) == nil else {
            throw KeychainError.invalidSecret
        }
        // SecItemAdd is atomic across the app and PacketTunnel processes.
        // Never upsert an identity: a loser of this race must adopt the
        // already persisted key rather than replace its enrolled public key.
        let candidate = Curve25519.KeyAgreement.PrivateKey().rawRepresentation
        return try ImmutableIdentityInstaller.install(
            candidate: candidate,
            insertIfAbsent: { newKey in
                var q = try query(identityAccount)
                q[kSecValueData as String] = newKey
                q[kSecAttrAccessible as String] =
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                let status = SecItemAdd(q as CFDictionary, nil)
                switch status {
                case errSecSuccess:
                    return .inserted
                case errSecDuplicateItem:
                    return .alreadyExists
                default:
                    throw KeychainError.osStatus(status)
                }
            },
            readExisting: { try read(identityAccount) }
        )
    }

    static func publicKeyBase64() throws -> String {
        let secret = try createIdentityIfNeeded()
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret)
        return key.publicKey.rawRepresentation.base64EncodedString()
    }

    private static func optionalPreSharedKey() throws -> Data? {
        guard let data = try read(pskAccount) else { return nil }
        guard data.count == 32 else { throw KeychainError.invalidSecret }
        // A present but all-zero PSK is the neutral/default key, not an
        // authenticated extra secret. Fail closed instead of silently
        // treating it as an enrolled preshared key.
        guard data.contains(where: { $0 != 0 }) else {
            throw KeychainError.invalidSecret
        }
        return data
    }

    /// Prepare the three fresh write-ahead records while the native callback
    /// owner retains both local leases. Never call independently or resume a
    /// partial preparation. The snapshot supplier is checked by that owner.
    private static func prepareFreshEnrollmentUnderLease(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, generation: UUID, baselineDigest: String,
        verifyOwner: () throws -> Void, readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        guard claim.matches(expected) else { throw EnrollmentActivationIntentPolicy.Failure.wrongContext }
        let suffix = expected.requestID.uuidString.lowercased()
        func check() throws {
            try Task.checkCancellation()
            guard SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            try verifyOwner()
            try Task.checkCancellation()
            guard SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
        }
        func profile() throws -> ServerProfile {
            guard let current = SharedProfileStore.load(),
                  current.publicKey == expected.serverPublicKey,
                  current.nativeBindingVersion == 2, current.routeMode == .split,
                  !current.onDemand, current.requiredPSK == nil, current.enrollmentAddress == nil,
                  try current.publicProfileDigest() == baselineDigest,
                  let native = try readNative(),
                  native.providerBundleIdentifier == AgentConstants.tunnelBundleID,
                  native.serverAddress == current.endpoint, native.isEnabled,
                  !native.isOnDemandEnabled, native.onDemandRuleCount == 0,
                  NativeProfileBindingPolicy.allowsStart(metadata: native.metadata, profileDigest: baselineDigest)
            else { throw AgentConfigurationError.nativeProfileMismatch }
            return current
        }
        func insert(_ account: String, _ bytes: Data) throws -> ImmutableIdentityInstaller.InsertResult {
            try check()
            var q = try query(account)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(q as CFDictionary, nil)
            switch status {
            case errSecSuccess: return .inserted
            case errSecDuplicateItem: return .alreadyExists
            default: throw KeychainError.osStatus(status)
            }
        }
        func evidence(_ original: ServerProfile) throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
            try historicalActivationEvidence(expected: expected, generation: generation,
                baselineDigest: baselineDigest, originalProfile: original)
        }
        func captured() throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
            try recoverActivationBaselineUnderLease(expected: expected, generation: generation, baselineDigest: baselineDigest)
        }
        try EnrollmentFreshPreparationPolicy.prepare(verifyOwner: check, recordsAreAbsent: {
            try !rotationRecordExists(enrollmentActivationAccount) &&
                !rotationRecordExists(enrollmentBaselineAccount) &&
                !rotationRecordExists(enrollmentNativeJournalAccount) &&
                !rotationRecordExists(enrollmentNativeDispatchAccount) &&
                !rotationRecordExists(enrollmentPublicCommitAccount) && !rotationRecordExists(enrollmentTerminalObservationAccount)
        }, reserveIntent: {
            try EnrollmentActivationIntentPolicy.reserve(claim: claim, expected: expected,
                generation: generation, baselineDigest: baselineDigest, readProfile: profile,
                readNative: { try readNative()?.metadata }, readPin: {
                    try check()
                    return try activationBaselinePin(server: expected.serverPublicKey, client: expected.clientPublicKey)
                }, readIntent: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.intent.v1." + suffix) },
                readClaim: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.claim.v1." + suffix) },
                readReservation: { try readDeviceOnlyEnrollmentPin(enrollmentActivationAccount) },
                insertIfAbsent: { try insert(enrollmentActivationAccount, $0) })
        }, reserveBaseline: {
            try EnrollmentActivationBaselinePolicy.reserve(verifyOwner: check, readProfile: { try profile() },
                readNative: readNative, readEvidence: evidence,
                readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentBaselineAccount) },
                insertIfAbsent: { try insert(enrollmentBaselineAccount, $0) })
        }, reserveJournal: {
            try EnrollmentNativeActivationJournalPolicy.reserve(verifyOwner: check, readEvidence: captured,
                readProfile: { try profile() }, readNative: readNative,
                readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
                insertIfAbsent: { try insert(enrollmentNativeJournalAccount, $0) })
        }, verifyPrepared: {
            guard try EnrollmentNativeActivationJournalPolicy.recover(verifyOwner: check,
                readEvidence: captured, readProfile: { try profile() }, readNative: readNative,
                readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) }) == .baselineBoth,
                  try !rotationRecordExists(enrollmentNativeDispatchAccount),
                  try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
                throw EnrollmentFreshPreparationPolicy.Failure.changedEvidence
            }
        })
    }

    /// Acquire before requesting native inventory. The future authenticated
    /// callback owner must retain this one-use session until terminal drain.
    /// Its snapshot supplier must check unique disconnected native inventory.
    /// No startup, rollback, durable completion or evidence retirement.
    static func makeEnrollmentPublicCommitSession(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID, commitID: UUID,
        verifyOwner: @escaping () throws -> Void) throws -> EnrollmentPublicCommitSession {
        guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
        let deadline = ContinuousClock().now.advanced(by: .seconds(30))
        var handles: [CredentialLifetimeLease]? = try acquireCredentialMutationLease()
        var attempted = false
        var published = false
        func checkOwner() throws {
            guard Thread.isMainThread, ContinuousClock().now < deadline,
                  SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            try Task.checkCancellation()
            try verifyOwner()
            try Task.checkCancellation()
            guard ContinuousClock().now < deadline,
                  SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
        }
        try checkOwner()
        guard try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        return EnrollmentPublicCommitSession(commit: { readNative in
            guard Thread.isMainThread, !attempted, let activeHandles = handles else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            // Consume write authority before any external callback; retain
            // both leases only after successful synchronous publication.
            attempted = true
            defer {
                if !published { handles = nil }
                withExtendedLifetime(activeHandles) {}
            }
            try checkOwner()
            try EnrollmentPublicCommitReservationPolicy.commit(expected: expected, dispatchID: dispatchID,
                commitID: commitID, verifyOwner: checkOwner, readEvidence: {
                    try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                        baselineDigest: baselineDigest)
                }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
                readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
                readProfile: { SharedProfileStore.load() }, readNative: readNative,
                readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount) },
                insertIfAbsent: { bytes in
                    var q = try query(enrollmentPublicCommitAccount)
                    q[kSecValueData as String] = bytes
                    q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                    q[kSecAttrSynchronizable as String] = false
                    switch SecItemAdd(q as CFDictionary, nil) {
                    case errSecSuccess: return .inserted
                    case errSecDuplicateItem: return .alreadyExists
                    case let status: throw KeychainError.osStatus(status)
                    }
                }, write: { authorization in
                    try SharedProfileStore.saveEnrollmentCandidate(authorization, verifyOwner: checkOwner)
                })
            published = true
        }, finish: { readNative in
            guard Thread.isMainThread, published, let activeHandles = handles else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            // Consume terminal observation before external callbacks. No
            // replay or second finish even if the readback throws.
            handles = nil
            defer { withExtendedLifetime(activeHandles) {} }
            try checkOwner()
            try EnrollmentTerminalObservationPolicy.reserve(dispatchID: dispatchID, commitID: commitID,
                verifyOwner: checkOwner, readCandidateCommit: {
                    try EnrollmentPublicCommitReservationPolicy.candidateCommitBytes(expected: expected,
                        dispatchID: dispatchID, commitID: commitID, verifyOwner: checkOwner, readEvidence: {
                            try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                                baselineDigest: baselineDigest)
                        }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
                        readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
                        readProfile: { SharedProfileStore.load() }, readNative: readNative,
                        readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount) })
                }, readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentTerminalObservationAccount) },
                insertIfAbsent: { bytes in
                    try checkOwner()
                    var q = try query(enrollmentTerminalObservationAccount)
                    q[kSecValueData as String] = bytes
                    q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                    q[kSecAttrSynchronizable as String] = false
                    switch SecItemAdd(q as CFDictionary, nil) {
                    case errSecSuccess: return .inserted
                    case errSecDuplicateItem: return .alreadyExists
                    case let status: throw KeychainError.osStatus(status)
                    }
                })
            try checkOwner()
        })
    }

    /// Read-only recovery of an exact public commitment under both leases.
    /// No remote freshness, replay, repair, marker retirement or activation.
    static func recoverEnrollmentPublicCommit(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readNative: () throws -> NativePreferenceCommitSnapshot?)
        throws -> EnrollmentNativeActivationJournalPolicy.Observation {
        guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        return try EnrollmentPublicCommitReservationPolicy.recover(expected: expected,
            dispatchID: dispatchID, commitID: commitID, verifyOwner: {
                try Task.checkCancellation()
                guard SharedPreferenceWriteJournal.current.state == .clear else {
                    throw AgentConfigurationError.preferenceRecoveryRequired
                }
                try verifyOwner()
                try Task.checkCancellation()
                guard SharedPreferenceWriteJournal.current.state == .clear else {
                    throw AgentConfigurationError.preferenceRecoveryRequired
                }
            }, readEvidence: {
                try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                    baselineDigest: baselineDigest)
            }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
            readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
            readProfile: { SharedProfileStore.load() }, readNative: readNative,
            readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount) })
    }

    /// Read the current device-only signer and active identity inside the
    /// terminal read-only custody callback. No migration or write.
    static func readEnrollmentTerminalSigningPin(expected: MacEnrollmentAddressReceipt.Expected) throws -> Data {
        guard Thread.isMainThread, SharedPreferenceWriteJournal.current.state == .clear else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        return try activationEvidencePin(server: expected.serverPublicKey, client: expected.clientPublicKey)
    }

    /// Historical terminal record validation. Synchronous callers already
    /// supply the native snapshot reader; asynchronous native owners should
    /// acquire the session before requesting a fresh OS inventory.
    static func recoverEnrollmentTerminalObservation(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID, commitID: UUID,
        verifyOwner: @escaping () throws -> Void, readNative: @escaping () throws -> NativePreferenceCommitSnapshot?,
        inspect: @escaping (EnrollmentTerminalObservationPolicy.VerifiedObservation) throws -> Void = { _ in }) throws {
        let session = try makeEnrollmentTerminalReadSession(expected: expected, generation: generation,
            baselineDigest: baselineDigest, dispatchID: dispatchID, commitID: commitID, verifyOwner: verifyOwner)
        try session.inspect(readNative, inspect)
    }

    /// Acquire both descriptor leases BEFORE independent native inventory.
    /// One-shot synchronous inspection; no network dispatch or OS write.
    /// Any copied observation is historical evidence, not a live capability.
    static func makeEnrollmentTerminalReadSession(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID, commitID: UUID,
        verifyOwner: @escaping () throws -> Void) throws -> EnrollmentTerminalReadSession {
        guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
        var handles: [CredentialLifetimeLease]? = try acquireCredentialMutationLease()
        func check() throws {
            try Task.checkCancellation()
            guard Thread.isMainThread, SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            try verifyOwner()
            try Task.checkCancellation()
            guard SharedPreferenceWriteJournal.current.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
        }
        try check()
        return .init(inspect: { readNative, inspect in
            guard Thread.isMainThread, let lease = handles else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            handles = nil
            defer { withExtendedLifetime(lease) {} }
            func readObservation() throws -> EnrollmentTerminalObservationPolicy.VerifiedObservation {
                try EnrollmentTerminalObservationPolicy.recover(dispatchID: dispatchID, commitID: commitID,
                    verifyOwner: check, readCandidateCommit: {
                        try EnrollmentPublicCommitReservationPolicy.candidateCommitBytes(expected: expected,
                            dispatchID: dispatchID, commitID: commitID, verifyOwner: check, readEvidence: {
                                try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                                    baselineDigest: baselineDigest)
                            }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
                            readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
                            readProfile: { SharedProfileStore.load() }, readNative: readNative,
                            readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount) })
                    }, readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentTerminalObservationAccount) })
            }
            try EnrollmentTerminalObservationPolicy.inspectUnderCustody(verifyOwner: check,
                readObservation: readObservation, inspect: inspect)
        })
    }

    /// Trusted future owner only. Reserve public commitment under both leases
    /// after exact native candidate readback and a clear generic OS journal.
    /// No profile write, marker retirement, activation or retry authority.
    static func reserveEnrollmentPublicCommit(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID, commitID: UUID,
        verifyOwner: () throws -> Void, readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        try EnrollmentPublicCommitReservationPolicy.reserve(expected: expected, dispatchID: dispatchID,
            commitID: commitID, verifyOwner: {
                try Task.checkCancellation()
                guard SharedPreferenceWriteJournal.current.state == .clear else {
                    throw AgentConfigurationError.preferenceRecoveryRequired
                }
                try verifyOwner()
                try Task.checkCancellation()
                guard SharedPreferenceWriteJournal.current.state == .clear else {
                    throw AgentConfigurationError.preferenceRecoveryRequired
                }
            }, readEvidence: {
                try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                    baselineDigest: baselineDigest)
            }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
            readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
            readProfile: { SharedProfileStore.load() }, readNative: readNative,
            readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount) },
            insertIfAbsent: { bytes in
                var q = try query(enrollmentPublicCommitAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                switch SecItemAdd(q as CFDictionary, nil) {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                case let status: throw KeychainError.osStatus(status)
                }
            })
    }

    /// Retained by the native callback owner until terminal callback drain.
    /// All calls are main-queue confined; the descriptor locks are nonblocking.
    private final class NativeEnrollmentWriteCustody {
        let handles: [CredentialLifetimeLease]
        let journal: PreferenceWriteJournal
        var attempted = false
        var token: UUID?
        var evidence: EnrollmentActivationIntentPolicy.HistoricalReservation?
        init(handles: [CredentialLifetimeLease], journal: PreferenceWriteJournal) {
            self.handles = handles
            self.journal = journal
        }
    }

    /// Acquire before requesting a fresh OS inventory, reserve and mark
    /// before submission, and retain through terminal callback drain.
    /// The trusted owner must supply current remote authorization independently.
    /// No marker removal on failure or timeout. A verified native-only
    /// readback clears just the generic pending-OS marker, not enrollment
    /// evidence, dispatch, or activation safeguards.
    static func makeEnrollmentNativeWriteSession(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, generation: UUID, baselineDigest: String,
        dispatchID: UUID, verifyOwner: @escaping () throws -> Void) throws -> EnrollmentNativeWriteSession {
        guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
        let journal = SharedPreferenceWriteJournal.current
        guard claim.matches(expected), generation.uuidString != "00000000-0000-0000-0000-000000000000",
              dispatchID.uuidString != "00000000-0000-0000-0000-000000000000" else {
            throw EnrollmentActivationIntentPolicy.Failure.wrongContext
        }
        let custody = NativeEnrollmentWriteCustody(handles: try acquireCredentialMutationLease(), journal: journal)
        func checkOwner() throws {
            guard Thread.isMainThread else { throw AgentConfigurationError.preferenceRecoveryRequired }
            try verifyOwner()
        }
        func evidence() throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
            try recoverActivationBaselineUnderLease(expected: expected, generation: generation, baselineDigest: baselineDigest)
        }
        func verifyDispatch() throws {
            try EnrollmentNativeDispatchPolicy.verifyHistorical(expected: expected, dispatchID: dispatchID,
                readEvidence: evidence, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
                readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) })
        }
        return EnrollmentNativeWriteSession(prepare: { native in
            try checkOwner()
            guard !custody.attempted, custody.journal.state == .clear else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            custody.attempted = true
            try prepareFreshEnrollmentUnderLease(claim: claim, expected: expected, generation: generation,
                baselineDigest: baselineDigest, verifyOwner: checkOwner, readNative: { native })
            try reserveEnrollmentNativeDispatchUnderLease(claim: claim, expected: expected, generation: generation,
                baselineDigest: baselineDigest, dispatchID: dispatchID, verifyOwner: checkOwner, readNative: { native })
            let exact = try evidence()
            try verifyDispatch()
            guard EnrollmentNativeActivationJournalPolicy.observe(exact, profile: SharedProfileStore.load(),
                native: native) == .baselineBoth else { throw AgentConfigurationError.nativeProfileMismatch }
            try checkOwner()
            let token = try custody.journal.begin()
            custody.token = token
            custody.evidence = exact
            try verifyDispatch()
            try checkOwner()
            guard custody.journal.state == .pending(token) else { throw AgentConfigurationError.preferenceRecoveryRequired }
            return exact.candidateDigest
        }, verifyBeforeSubmit: { native in
            try checkOwner()
            guard let token = custody.token, let exact = custody.evidence,
                  custody.journal.state == .pending(token), try evidence() == exact else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            try verifyDispatch()
            guard EnrollmentNativeActivationJournalPolicy.observe(exact, profile: SharedProfileStore.load(),
                native: native) == .baselineBoth else { throw AgentConfigurationError.nativeProfileMismatch }
            try checkOwner()
            guard custody.journal.state == .pending(token), try evidence() == exact else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
        }, finish: { native in
            try checkOwner()
            guard let token = custody.token, let exact = custody.evidence,
                  custody.journal.state == .pending(token), try evidence() == exact else {
                throw AgentConfigurationError.preferenceRecoveryRequired
            }
            try verifyDispatch()
            guard EnrollmentNativeActivationJournalPolicy.observe(exact, profile: SharedProfileStore.load(),
                native: native) == .nativeCandidateOnly else { throw AgentConfigurationError.nativeProfileMismatch }
            try checkOwner()
            try verifyDispatch()
            guard try evidence() == exact,
                  EnrollmentNativeActivationJournalPolicy.observe(exact, profile: SharedProfileStore.load(),
                    native: native) == .nativeCandidateOnly else { throw AgentConfigurationError.nativeProfileMismatch }
            // The final Keychain/profile reads may have consumed the remaining
            // authorization lifetime; recheck immediately before retirement.
            try checkOwner()
            try custody.journal.finish(token)
            custody.token = nil
        })
    }

    /// Future live native transaction owner only. The independent owner
    /// callback must verify fresh remote authorization and unique disconnected
    /// OS inventory; the supplied snapshot is not proof by itself.
    static func reserveEnrollmentNativeDispatch(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, generation: UUID, baselineDigest: String,
        dispatchID: UUID, verifyOwner: () throws -> Void,
        readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try reserveEnrollmentNativeDispatchUnderLease(claim: claim, expected: expected, generation: generation,
            baselineDigest: baselineDigest, dispatchID: dispatchID, verifyOwner: verifyOwner, readNative: readNative)
    }

    private static func reserveEnrollmentNativeDispatchUnderLease(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, generation: UUID, baselineDigest: String,
        dispatchID: UUID, verifyOwner: () throws -> Void,
        readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        guard try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        try EnrollmentNativeDispatchPolicy.reserve(claim: claim, expected: expected, dispatchID: dispatchID,
            verifyOwner: {
                try Task.checkCancellation()
                try verifyOwner()
            }, readEvidence: {
                try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                    baselineDigest: baselineDigest)
            }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
            readProfile: { SharedProfileStore.load() }, readNative: readNative,
            readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) },
            insertIfAbsent: { bytes in
                var q = try query(enrollmentNativeDispatchAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                switch SecItemAdd(q as CFDictionary, nil) {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                case let status: throw KeychainError.osStatus(status)
                }
            })
    }

    /// Historical verification only. A pending OS preference journal still
    /// blocks acquisition; do not interpret callback ambiguity as cancellation.
    static func verifyHistoricalEnrollmentNativeDispatch(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, dispatchID: UUID) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try EnrollmentNativeDispatchPolicy.verifyHistorical(expected: expected, dispatchID: dispatchID,
            readEvidence: {
                try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                    baselineDigest: baselineDigest)
            }, readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
            readDispatch: { try readDeviceOnlyEnrollmentPin(enrollmentNativeDispatchAccount) })
    }

    /// Capture the exact historical V2 baseline before the journal writer.
    /// No profile bytes are taken from a native candidate or remote reply.
    static func reserveEnrollmentActivationBaseline(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, verifyOwner: () throws -> Void,
        readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(enrollmentNativeJournalAccount),
              try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        try EnrollmentActivationBaselinePolicy.reserve(verifyOwner: {
            try Task.checkCancellation()
            try verifyOwner()
        }, readProfile: { SharedProfileStore.load() }, readNative: readNative,
        readEvidence: { original in
            try historicalActivationEvidence(expected: expected, generation: generation,
                baselineDigest: baselineDigest, originalProfile: original)
        }, readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentBaselineAccount) },
        insertIfAbsent: { bytes in
            var q = try query(enrollmentBaselineAccount)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            switch SecItemAdd(q as CFDictionary, nil) {
            case errSecSuccess: return .inserted
            case errSecDuplicateItem: return .alreadyExists
            case let status: throw KeychainError.osStatus(status)
            }
        })
    }

    /// Private historical recovery helper. Caller holds both leases.
    private static func recoverActivationBaselineUnderLease(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String) throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
        try EnrollmentActivationBaselinePolicy.recover(
            readRecord: { try readDeviceOnlyEnrollmentPin(enrollmentBaselineAccount) },
            readEvidence: { original in
                try historicalActivationEvidence(expected: expected, generation: generation,
                    baselineDigest: baselineDigest, originalProfile: original)
            })
    }

    /// Trusted transaction owner only; the native snapshot callback must
    /// be synchronous, freshly verified and fenced. No native write here.
    static func reserveEnrollmentActivationIntent(claim: VerifiedEnrollmentReceiptPolicy.Claim,
        expected: MacEnrollmentAddressReceipt.Expected, daemonGeneration: UUID, baselineDigest: String,
        readNative: () throws -> [String: Any]?) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        let suffix = expected.requestID.uuidString.lowercased()
        try EnrollmentActivationIntentPolicy.reserve(claim: claim, expected: expected,
            generation: daemonGeneration, baselineDigest: baselineDigest,
            readProfile: {
                guard let profile = SharedProfileStore.load() else { throw AgentConfigurationError.missingProfile }
                return profile
            }, readNative: readNative, readPin: {
                try Task.checkCancellation()
                return try activationBaselinePin(server: expected.serverPublicKey, client: expected.clientPublicKey)
            }, readIntent: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.intent.v1." + suffix) },
            readClaim: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.claim.v1." + suffix) },
            readReservation: { try readDeviceOnlyEnrollmentPin(enrollmentActivationAccount) },
            insertIfAbsent: { bytes in
                var q = try query(enrollmentActivationAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                switch SecItemAdd(q as CFDictionary, nil) {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                case let status: throw KeychainError.osStatus(status)
                }
            })
    }

    /// Read-only pre-write recovery. A partial native write needs a future
    /// journal owner; do not clear the reservation or retry activation.
    static func recoverEnrollmentActivationIntent(expected: MacEnrollmentAddressReceipt.Expected,
        daemonGeneration: UUID, baselineDigest: String, readNative: () throws -> [String: Any]?)
        throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let suffix = expected.requestID.uuidString.lowercased()
        return try EnrollmentActivationIntentPolicy.recover(expected: expected,
            generation: daemonGeneration, baselineDigest: baselineDigest, readProfile: {
                guard let profile = SharedProfileStore.load() else { throw AgentConfigurationError.missingProfile }
                return profile
            }, readNative: readNative, readPin: {
                try activationBaselinePin(server: expected.serverPublicKey, client: expected.clientPublicKey)
            }, readIntent: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.intent.v1." + suffix) },
            readClaim: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.claim.v1." + suffix) },
            readReservation: { try readDeviceOnlyEnrollmentPin(enrollmentActivationAccount) })
    }

    /// Future trusted native owner only. The original profile and expected
    /// context must be independently known, not derived from a journal.
    /// No asynchronous preference operations under these local leases.
    private static func historicalActivationEvidence(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String, originalProfile: ServerProfile)
        throws -> EnrollmentActivationIntentPolicy.HistoricalReservation {
        let suffix = expected.requestID.uuidString.lowercased()
        return try EnrollmentActivationIntentPolicy.recoverHistorical(expected: expected, generation: generation,
            baselineDigest: baselineDigest, originalProfile: originalProfile,
            readPin: { try activationEvidencePin(server: expected.serverPublicKey, client: expected.clientPublicKey) },
            readIntent: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.intent.v1." + suffix) },
            readClaim: { try readDeviceOnlyEnrollmentPin("wireguard.enrollment.claim.v1." + suffix) },
            readReservation: { try readDeviceOnlyEnrollmentPin(enrollmentActivationAccount) })
    }

    static func reserveEnrollmentNativeActivationJournal(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String,
        verifyOwner: () throws -> Void, readNative: () throws -> NativePreferenceCommitSnapshot?) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        try EnrollmentNativeActivationJournalPolicy.reserve(verifyOwner: {
            try Task.checkCancellation()
            try verifyOwner()
        }, readEvidence: {
            try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                baselineDigest: baselineDigest)
        }, readProfile: { SharedProfileStore.load() }, readNative: readNative,
        readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) },
        insertIfAbsent: { bytes in
            var q = try query(enrollmentNativeJournalAccount)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            switch SecItemAdd(q as CFDictionary, nil) {
            case errSecSuccess: return .inserted
            case errSecDuplicateItem: return .alreadyExists
            case let status: throw KeychainError.osStatus(status)
            }
        })
    }

    /// Existing preference journal must be clear: an outstanding OS
    /// callback remains blocked and cannot be interpreted as cancellation.
    /// Observation does not repair either store or clear any marker.
    static func recoverEnrollmentNativeActivationJournal(expected: MacEnrollmentAddressReceipt.Expected,
        generation: UUID, baselineDigest: String,
        verifyOwner: () throws -> Void, readNative: () throws -> NativePreferenceCommitSnapshot?)
        throws -> EnrollmentNativeActivationJournalPolicy.Observation {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        return try EnrollmentNativeActivationJournalPolicy.recover(verifyOwner: verifyOwner, readEvidence: {
            try recoverActivationBaselineUnderLease(expected: expected, generation: generation,
                baselineDigest: baselineDigest)
        }, readProfile: { SharedProfileStore.load() }, readNative: readNative,
        readJournal: { try readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount) })
    }

    /// Persist independently authorized owner context before any exchange.
    /// Both cooperating credential locks and clear preference journal are
    /// mandatory. No network dispatch, claim or profile activation.
    static func persistEnrollmentOwnerIntent(expected: MacEnrollmentAddressReceipt.Expected,
        daemonGeneration: UUID, mode: EnrollmentOwnerIntentPolicy.Mode = .historicalOrInsert)
        throws -> EnrollmentOwnerIntentPolicy.Recovered {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let account = "wireguard.enrollment.intent.v1." + expected.requestID.uuidString.lowercased()
        if mode == .freshExchange {
            let claimAccount = "wireguard.enrollment.claim.v1." + expected.requestID.uuidString.lowercased()
            guard try readDeviceOnlyEnrollmentPin(claimAccount) == nil
                else { throw EnrollmentOwnerIntentPolicy.Failure.alreadyReserved }
        }
        return try EnrollmentOwnerIntentPolicy.persist(expected: expected, daemonGeneration: daemonGeneration,
            mode: mode, readPin: { try freshnessPin(server: expected.serverPublicKey, client: expected.clientPublicKey) },
            readIntent: { try readDeviceOnlyEnrollmentPin(account) },
            insertIfAbsent: { bytes in
                var q = try query(account)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                let status = SecItemAdd(q as CFDictionary, nil)
                if mode == .freshExchange && status == errSecDuplicateItem {
                    throw EnrollmentOwnerIntentPolicy.Failure.alreadyReserved
                }
                guard status == errSecSuccess || status == errSecDuplicateItem else {
                    throw KeychainError.osStatus(status)
                }
            })
    }

    /// Read-only independently scoped historical owner intent. No discovery,
    /// resend permission or claim. Caller still must reauthorize remotely.
    static func recoverEnrollmentOwnerIntent(scope: EnrollmentOwnerIntentPolicy.Scope)
        throws -> EnrollmentOwnerIntentPolicy.Recovered {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let account = "wireguard.enrollment.intent.v1." + scope.requestID.uuidString.lowercased()
        return try EnrollmentOwnerIntentPolicy.recover(scope: scope,
            readPin: { try freshnessPin(server: scope.serverPublicKey, client: scope.clientPublicKey) },
            readIntent: { try readDeviceOnlyEnrollmentPin(account) })
    }

    // Pin account scoped by the canonical server key. The stored record
    // additionally binds the current client identity. A different signer
    // or client for this server is deliberately NOT an automatic re-pair.
    private static func enrollmentPinAccount(_ server: String) throws -> String {
        guard CanonicalWireGuardPublicKeyPolicy.accepts(server) else {
            throw KeychainError.invalidSecret
        }
        return "wireguard.enrollment.signing-pin.v1." + server
    }

    private static func readDeviceOnlyEnrollmentPin(_ account: String) throws -> Data? {
        var q = try query(account)
        q[kSecAttrSynchronizable as String] = false
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
        guard let data = item as? Data else { throw KeychainError.invalidSecret }
        return data
    }

    /// Future trusted UI only, under the cross-store pairing transaction
    /// lease. Never call from QR import or automatically from a receipt.
    static func installEnrollmentSigningPin(_ confirmed: EnrollmentSigningPinPolicy.Confirmed) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let account = try enrollmentPinAccount(confirmed.serverPublicKey)
        try EnrollmentSigningPinPolicy.install(confirmed, verifyLocalState: {
            let active = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existingIdentity())
                .publicKey.rawRepresentation.base64EncodedString()
            guard active == confirmed.clientPublicKey,
                  let profile = SharedProfileStore.load(),
                  profile.publicKey == confirmed.serverPublicKey, profile.requiredPSK == nil, profile.enrollmentAddress == nil, try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount),
                  try read(pskAccount) == nil, try read(boundPSKAccount) == nil,
                  try read(pskStageAccount) == nil, try !rotationRecordExists(pskInstallationEvidenceAccount), try !rotationRecordExists(pskInstallationIntentAccount), try read(rotationStageAccount) == nil,
                  try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount)
                  else { throw KeychainError.invalidSecret }
        }, readPin: {
            try readDeviceOnlyEnrollmentPin(account)
        }, insertIfAbsent: { bytes in
            var q = try query(account)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(q as CFDictionary, nil)
            guard status == errSecSuccess || status == errSecDuplicateItem else {
                throw KeychainError.osStatus(status)
            }
        })
    }

    private static func existingEnrollmentSigningPin(server: String, client: String) throws -> Data {
        let account = try enrollmentPinAccount(server)
        guard let pin = EnrollmentSigningPinPolicy.load(try readDeviceOnlyEnrollmentPin(account),
                serverPublicKey: server, clientPublicKey: client) else {
            throw KeychainError.invalidSecret
        }
        return pin
    }

    /// Production-side verification reads the independently confirmed pin
    /// from Keychain, never from a received envelope. Expected transaction
    /// context still must come from the authenticated control transaction.
    static func verifyEnrollmentReceipt(receiptBytes: Data, signature: Data,
        expected: MacEnrollmentAddressReceipt.Expected) throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        let pin = try existingEnrollmentSigningPin(server: expected.serverPublicKey,
                                                   client: expected.clientPublicKey)
        return try VerifiedEnrollmentReceiptPolicy.verify(receiptBytes: receiptBytes, signature: signature,
            trust: .init(signingPublicKey: pin, expected: expected))
    }

    /// Bounded shared wire decoder. Independent expected context and the
    /// local persisted pin are required; no Keychain claim or profile write.
    static func verifyEnrollmentReceiptEnvelope(_ wire: Data,
        expected: MacEnrollmentAddressReceipt.Expected) throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        guard (1...MacSignedEnrollmentReceipt.maxWireBytes).contains(wire.count) else {
            throw VerifiedEnrollmentReceiptPolicy.ClaimError.invalidReceipt
        }
        let pin = try existingEnrollmentSigningPin(server: expected.serverPublicKey,
                                                   client: expected.clientPublicKey)
        return try MacSignedEnrollmentReceipt.verifyWire(wire,
            trust: .init(signingPublicKey: pin, expected: expected))
    }

    /// Read-only local precondition for future authenticated enrollment.
    /// Never generate an identity, migrate a pin, or write preferences here.
    private static func freshnessPin(server: String, client: String) throws -> Data {
        guard try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        return try activationBaselinePin(server: server, client: client)
    }

    // The activation owner alone may inspect the unchanged baseline
    // with an existing reservation; never bypass other credential gates.
    private static func activationBaselinePin(server: String, client: String) throws -> Data {
        guard let profile = SharedProfileStore.load(), profile.publicKey == server,
              profile.requiredPSK == nil, profile.enrollmentAddress == nil else { throw KeychainError.invalidSecret }
        return try activationEvidencePin(server: server, client: client)
    }

    /// Historical evidence only. The current profile may be partially
    /// changed; active identity and competing credentials must not drift.
    private static func activationEvidencePin(server: String, client: String) throws -> Data {
        let active = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existingIdentity())
            .publicKey.rawRepresentation.base64EncodedString()
        guard active == client,
              try read(pskAccount) == nil, try read(boundPSKAccount) == nil,
              try read(pskStageAccount) == nil, try !rotationRecordExists(pskInstallationEvidenceAccount), try !rotationRecordExists(pskInstallationIntentAccount), try read(rotationStageAccount) == nil,
              try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount)
              else { throw KeychainError.invalidSecret }
        return try existingEnrollmentSigningPin(server: server, client: client)
    }

    /// The caller must establish an authorized local request independently.
    /// No network caller, Keychain mutation or native profile activation.
    static func beginEnrollmentFreshness(requestID: UUID, server: String, client: String)
        throws -> EnrollmentReceiptFreshnessSession {
        let pin = try freshnessPin(server: server, client: client)
        return try EnrollmentReceiptFreshnessSession(requestID: requestID,
            serverPublicKey: server, clientPublicKey: client, independentlyPinnedSigner: pin)
    }

    /// Only the locally created session determines identity/context. Recheck
    /// current profile, identity and pin inside the one-shot actor twice.
    static func verifyFreshEnrollmentResponse(_ bytes: Data, session: EnrollmentReceiptFreshnessSession)
        async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        let challenge = await session.challenge
        return try await session.verifyWire(bytes, readPersistedPin: {
            try freshnessPin(server: challenge.serverPublicKey, client: challenge.clientPublicKey)
        })
    }

    /// Future trusted transport owner. The local one-shot actor owns the
    /// challenge and deadline, not the transport. Recheck actual local pin,
    /// profile and identity during final verification. No production caller.
    static func verifyFreshEnrollmentStream(session: EnrollmentReceiptFreshnessSession,
        send: @Sendable (EnrollmentReceiptFreshnessSession.Challenge, ContinuousClock.Instant) async throws -> Void,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?)
        async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        let challenge = await session.challenge
        return try await session.verifyStream(send: send, read: read, readPersistedPin: {
            try freshnessPin(server: challenge.serverPublicKey, client: challenge.clientPublicKey)
        })
    }

    /// Exact authorized SAPF exchange for a future trusted transport owner.
    /// Context and daemon generation come from independent authorization,
    /// never the response. No live endpoint or profile activation.
    static func verifyAuthorizedEnrollmentStream(session: EnrollmentReceiptFreshnessSession,
        expected: MacEnrollmentAddressReceipt.Expected, daemonGeneration: UUID,
        send: @Sendable (Data, ContinuousClock.Instant) async throws -> Void,
        read: @Sendable (Int, ContinuousClock.Instant) async throws -> Data?)
        async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try await session.verifyAuthorizedStream(expected: expected, daemonGeneration: daemonGeneration,
            send: send, read: read, readPersistedPin: {
                try freshnessPin(server: expected.serverPublicKey, client: expected.clientPublicKey)
            })
    }

    /// Connect the durable intent, exact one-shot authenticated exchange,
    /// and insert-only claim. The external owner must authenticate its
    /// channel and authorization BEFORE calling; these closures are NOT
    /// an endpoint, authentication capability or authorization protocol.
    /// No credential locks are held over network suspension. Claim
    /// revalidates the exact durable context under both local locks.
    static func completeAuthorizedEnrollmentClaim(expected: MacEnrollmentAddressReceipt.Expected,
        daemonGeneration: UUID, connection: EnrollmentBoundedConnection)
        async throws -> VerifiedEnrollmentReceiptPolicy.Claim {
        defer { connection.close() }
        try Task.checkCancellation()
        // Existing or ambiguous reservations are recovery-only; do not create
        // a second stream for the same independently authorized request.
        let intent = try persistEnrollmentOwnerIntent(expected: expected, daemonGeneration: daemonGeneration,
            mode: .freshExchange)
        let session = try beginEnrollmentFreshness(requestID: expected.requestID,
            server: expected.serverPublicKey, client: expected.clientPublicKey)
        return try await session.verifyAuthorizedAndClaim(expected: intent.expected,
            daemonGeneration: intent.daemonGeneration,
            send: { bytes, deadline in try await connection.send(bytes, deadline: deadline) },
            read: { maximum, deadline in try await connection.read(maximum, deadline: deadline) },
            readPersistedPin: {
                try freshnessPin(server: expected.serverPublicKey, client: expected.clientPublicKey)
            }, claim: { verified in
                try claimVerifiedEnrollmentReceipt(verified, validateOwnerIntent: {
                    try Task.checkCancellation()
                    let account = "wireguard.enrollment.intent.v1." + expected.requestID.uuidString.lowercased()
                    let stored = try EnrollmentOwnerIntentPolicy.recover(
                        scope: .init(requestID: expected.requestID, serverPublicKey: expected.serverPublicKey,
                                     clientPublicKey: expected.clientPublicKey),
                        readPin: { try freshnessPin(server: expected.serverPublicKey, client: expected.clientPublicKey) },
                        readIntent: { try readDeviceOnlyEnrollmentPin(account) })
                    guard stored.expected == expected, stored.daemonGeneration == daemonGeneration
                        else { throw EnrollmentOwnerIntentPolicy.Failure.conflictingIntent }
                })
            })
    }

    /// Future authenticated client transaction owner only. No UI or tunnel
    /// caller. The independently pinned signing identity and expected
    /// receipt context must already have been established out of band.
    /// Atomic Keychain claim prevents app/extension racing the same request;
    /// this is not a native preferences commit or permission to start VPN.
    private static func claimVerifiedEnrollmentReceipt(_ verified: VerifiedEnrollmentReceiptPolicy.Verified,
        validateOwnerIntent: () throws -> Void)
        throws -> VerifiedEnrollmentReceiptPolicy.Claim {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let account = "wireguard.enrollment.claim.v1." + verified.requestID.uuidString.lowercased()
        return try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {
            try validateOwnerIntent()
            let active = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existingIdentity())
                .publicKey.rawRepresentation.base64EncodedString()
            guard active == verified.clientPublicKey,
                  let profile = SharedProfileStore.load(),
                  profile.publicKey == verified.serverPublicKey, profile.requiredPSK == nil, profile.enrollmentAddress == nil, try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount),
                  try existingEnrollmentSigningPin(server: verified.serverPublicKey,
                    client: verified.clientPublicKey) == verified.signingPublicKey,
                  try read(pskAccount) == nil, try read(boundPSKAccount) == nil,
                  try read(pskStageAccount) == nil, try !rotationRecordExists(pskInstallationEvidenceAccount), try !rotationRecordExists(pskInstallationIntentAccount), try read(rotationStageAccount) == nil,
                  try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount)
                  else { throw KeychainError.invalidSecret }
        }, readClaim: {
            // Scope readback to the same non-synchronizable account.
            var q = try query(account)
            q[kSecAttrSynchronizable as String] = false
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(q as CFDictionary, &item)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
            guard let data = item as? Data else { throw KeychainError.invalidSecret }
            return data
        }, insertIfAbsent: { bytes in
            var q = try query(account)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(q as CFDictionary, nil)
            switch status {
            case errSecSuccess: return .inserted
            case errSecDuplicateItem: return .alreadyExists
            default: throw KeychainError.osStatus(status)
            }
        })
    }

    /// Historical receipt evidence only. Derive exact context from the
    /// independently scoped durable intent and verify both records under
    /// one lease. No writes, new dispatch, claim or native activation.
    static func recoverEnrollmentClaimEvidence(scope: EnrollmentOwnerIntentPolicy.Scope)
        throws -> EnrollmentOwnerIntentPolicy.RecoveredClaim {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let suffix = scope.requestID.uuidString.lowercased()
        let intentAccount = "wireguard.enrollment.intent.v1." + suffix
        let claimAccount = "wireguard.enrollment.claim.v1." + suffix
        return try EnrollmentOwnerIntentPolicy.recoverClaim(scope: scope,
            readPin: { try freshnessPin(server: scope.serverPublicKey, client: scope.clientPublicKey) },
            readIntent: { try readDeviceOnlyEnrollmentPin(intentAccount) },
            readClaim: { try readDeviceOnlyEnrollmentPin(claimAccount) })
    }

    /// Shared App Group lifetime exclusion for participating tunnel and
    /// credential writers. No blocking wait on the caller's queue.
    static func acquireCredentialLifetimeLease() throws -> CredentialLifetimeLease {
        try CredentialLifetimeLease.acquire(in: FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: AgentConstants.appGroup))
    }

    /// Exclude native preference writers and any interrupted OS write.
    private static func acquireCredentialMutationLease() throws -> [CredentialLifetimeLease] {
        let journal = SharedPreferenceWriteJournal.current
        return try CredentialLifetimeLease.acquireMutation(in: journal.directory) {
            guard journal.state == .clear else { throw AgentConfigurationError.preferenceRecoveryRequired }
        }
    }

    /// Presence-only query for rotation records. Do not return candidate
    /// private bytes or even decode an intent on the ordinary tunnel path.
    private static func rotationRecordExists(_ account: String) throws -> Bool {
        var q = try query(account)
        q[kSecReturnData as String] = false
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(q as CFDictionary, nil)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw KeychainError.osStatus(status)
        }
    }

    /// Called before ordinary startup and after asynchronous route setup.
    /// Presence of either unresolved credential transaction blocks startup.
    /// This is not atomic with other processes and does not quiesce sessions.
    static func requireCredentialStartupClear() throws {
        guard try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount) else {
            throw AgentConfigurationError.preferenceRecoveryRequired
        }
        do {
            try IdentityRotationIntentPolicy.requireClearForStartup(
                stageExists: { try rotationRecordExists(rotationStageAccount) },
                intentExists: { try rotationRecordExists(rotationIntentAccount) })
            guard try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else {
                throw IdentityRotationIntentPolicy.StartupFailure.pendingRotation
            }
        } catch IdentityRotationIntentPolicy.StartupFailure.pendingRotation {
            throw KeychainError.pendingIdentityRotation
        }
        guard try !pskStageExists() else { throw KeychainError.pendingPSKProvisioning }
    }

    /// Presence-only query: the transport never receives staged secret bytes.
    private static func pskStageExists() throws -> Bool {
        if try rotationRecordExists(pskInstallationEvidenceAccount) || rotationRecordExists(pskInstallationIntentAccount) { return true }
        var q = try query(pskStageAccount)
        q[kSecReturnData as String] = false
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(q as CFDictionary, nil)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw KeychainError.osStatus(status)
        }
    }

    /// Only the exact client identity already selected for this codec can
    /// select a bound PSK. The legacy account is validated but never used.
    static func boundPreSharedKey(serverPublicKey: String, clientPrivateKey: Data,
                                  requirement: PeerPSKRequirement?) throws -> Data? {
        guard WireGuardPrivateIdentityPolicy.accepts(clientPrivateKey) else { throw KeychainError.invalidSecret }
        let clientPublicKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            .publicKey.rawRepresentation.base64EncodedString()
        let legacyPresent = try optionalPreSharedKey() != nil
        guard !legacyPresent else { throw KeychainError.unboundPreSharedKey }
        let pendingStage = try pskStageExists()
        let record = try read(boundPSKAccount)
        do {
            let selected = try PeerPSKBindingPolicy.select(serverPublicKey: serverPublicKey,
                clientPublicKey: clientPublicKey, legacyPresent: legacyPresent, boundRecord: record,
                requirement: requirement, pendingStagePresent: pendingStage)
            guard try pskStageExists() == false else {
                throw PeerPSKBindingPolicy.SelectionError.pendingStage
            }
            return selected
        } catch PeerPSKBindingPolicy.SelectionError.pendingStage {
            throw KeychainError.pendingPSKProvisioning
        } catch {
            throw KeychainError.invalidSecret
        }
    }

    /// Future authenticated provisioning owner only; no UI/transport caller.
    /// Initial enrollment only, never an automatic legacy migration or rekey.
    /// The caller must own the cross-store transaction; these local readbacks
    /// do not prove exclusion of another writer or a remote commit.
    /// Only a trusted authenticated channel owner may supply its exporter.
    /// This is local initial staging, never remote commit or activation.
    static func stageAuthenticatedInitialPSKEnvelope(_ wire: Data,
        context: PeerPSKConfidentialEnvelope.Context, authenticatedExporter: SymmetricKey)
        async throws -> PeerPSKConfidentialEnvelope.StagedAcknowledgment {
        let envelope = try PeerPSKConfidentialEnvelope(role: .recipient, context: context,
            authenticatedExporter: authenticatedExporter)
        return try await envelope.openAndStageConfirmed(wire) { server, requirement, secret in
            try stageInitialPreSharedKey(serverPublicKey: server, requirement: requirement, secret: secret)
        }
    }

    private static func stageInitialPreSharedKey(serverPublicKey: String,
                                        requirement: PeerPSKRequirement,
                                        secret: Data) throws -> PeerPSKBindingPolicy.StageReceipt {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(pskInstallationEvidenceAccount), try !rotationRecordExists(pskInstallationIntentAccount) else { throw KeychainError.pendingPSKProvisioning }
        return try PeerPSKBindingPolicy.stageInitial(serverPublicKey: serverPublicKey,
            requirement: requirement, secret: secret, mode: .freshEnvelope,
            verifyLocalState: {
                try Task.checkCancellation()
                try verifyInitialPSKLocalState(serverPublicKey: serverPublicKey, requirement: requirement)
            },
            readStage: { try read(pskStageAccount) },
            insertIfAbsent: { bytes in
                var q = try query(pskStageAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                let status = SecItemAdd(q as CFDictionary, nil)
                if status == errSecDuplicateItem { throw PeerPSKBindingPolicy.StageError.alreadyStaged }
                guard status == errSecSuccess else {
                    throw KeychainError.osStatus(status)
                }
            })
    }

    /// Read-only recovery; caller must hold the authenticated cross-store
    /// lease and already know the exact secret via a protected transcript.
    /// This cannot create a missing record or authorize remote commit.
    static func recoverInitialPreSharedKey(serverPublicKey: String,
                                          requirement: PeerPSKRequirement,
                                          expectedSecret: Data) throws -> PeerPSKBindingPolicy.StageReceipt {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        return try PeerPSKBindingPolicy.recoverInitial(serverPublicKey: serverPublicKey,
            requirement: requirement, expectedSecret: expectedSecret,
            verifyLocalState: { try verifyInitialPSKLocalState(serverPublicKey: serverPublicKey, requirement: requirement) },
            readStage: { try read(pskStageAccount) })
    }

    private static func verifyInitialPSKLocalState(serverPublicKey: String,
                                                  requirement: PeerPSKRequirement) throws {
        let active = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existingIdentity())
            .publicKey.rawRepresentation.base64EncodedString()
        guard active == requirement.clientPublicKey,
              let profile = SharedProfileStore.load(),
              profile.publicKey == serverPublicKey, profile.requiredPSK == nil, profile.enrollmentAddress == nil, try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount),
              try read(pskAccount) == nil, try read(boundPSKAccount) == nil,
              try read(rotationStageAccount) == nil,
              try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
    }

    /// Independent authenticated owner reserves the exact installation
    /// expectation before receiving an assertion. No network I/O under the
    /// lease, no redispatch or activation permission on success.
    static func reservePSKInstallationIntent(expected: PeerPSKInstallationEvidencePolicy.Expected) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(pskInstallationEvidenceAccount) else { throw KeychainError.pendingPSKProvisioning }
        try PeerPSKInstallationIntentPolicy.reserve(expected: expected, verifyLocalState: {
            try Task.checkCancellation()
            try verifyInitialPSKLocalState(serverPublicKey: expected.serverPublicKey, requirement: expected.requirement)
        }, readPin: {
            try existingEnrollmentSigningPin(server: expected.serverPublicKey, client: expected.requirement.clientPublicKey)
        }, readStage: { try readDeviceOnlyEnrollmentPin(pskStageAccount) },
        readIntent: { try readDeviceOnlyEnrollmentPin(pskInstallationIntentAccount) },
        insertIfAbsent: { bytes in
            var q = try query(pskInstallationIntentAccount)
            q[kSecValueData as String] = bytes
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecAttrSynchronizable as String] = false
            switch SecItemAdd(q as CFDictionary, nil) {
            case errSecSuccess: return .inserted
            case errSecDuplicateItem: return .alreadyExists
            case let status: throw KeychainError.osStatus(status)
            }
        })
    }

    private static func verifyPSKInstallationIntentUnderLease(_ expected: PeerPSKInstallationEvidencePolicy.Expected) throws {
        try PeerPSKInstallationIntentPolicy.verify(expected: expected, verifyLocalState: {
            try verifyInitialPSKLocalState(serverPublicKey: expected.serverPublicKey, requirement: expected.requirement)
        }, readPin: {
            try existingEnrollmentSigningPin(server: expected.serverPublicKey, client: expected.requirement.clientPublicKey)
        }, readStage: { try readDeviceOnlyEnrollmentPin(pskStageAccount) },
        readIntent: { try readDeviceOnlyEnrollmentPin(pskInstallationIntentAccount) })
    }

    /// Trusted owner only. Historical signed assertion and exact PSK proof;
    /// no remote dispatch, committed PSK, profile activation or stage deletion.
    static func persistPSKInstallationEvidence(expected: PeerPSKInstallationEvidencePolicy.Expected,
        assertionBytes: Data, proof: Data, signature: Data) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try PeerPSKInstallationEvidencePolicy.persist(expected: expected,
            assertionBytes: assertionBytes, proof: proof, signature: signature,
            verifyLocalState: {
                try Task.checkCancellation()
                try verifyInitialPSKLocalState(serverPublicKey: expected.serverPublicKey, requirement: expected.requirement)
                try verifyPSKInstallationIntentUnderLease(expected)
            }, readPin: {
                try existingEnrollmentSigningPin(server: expected.serverPublicKey, client: expected.requirement.clientPublicKey)
            }, readStage: { try readDeviceOnlyEnrollmentPin(pskStageAccount) },
            readRecord: { try readDeviceOnlyEnrollmentPin(pskInstallationEvidenceAccount) },
            insertIfAbsent: { bytes in
                var q = try query(pskInstallationEvidenceAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                switch SecItemAdd(q as CFDictionary, nil) {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                case let status: throw KeychainError.osStatus(status)
                }
            })
    }

    static func recoverPSKInstallationEvidence(expected: PeerPSKInstallationEvidencePolicy.Expected)
        throws -> PeerPSKInstallationEvidencePolicy.HistoricalEvidence {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        return try PeerPSKInstallationEvidencePolicy.recover(expected: expected, verifyLocalState: {
            try verifyInitialPSKLocalState(serverPublicKey: expected.serverPublicKey, requirement: expected.requirement)
            try verifyPSKInstallationIntentUnderLease(expected)
        }, readPin: {
            try existingEnrollmentSigningPin(server: expected.serverPublicKey, client: expected.requirement.clientPublicKey)
        }, readStage: { try readDeviceOnlyEnrollmentPin(pskStageAccount) },
        readRecord: { try readDeviceOnlyEnrollmentPin(pskInstallationEvidenceAccount) })
    }

    /// Local readback gate only. Rotation of PSK-protected peers requires
    /// a coordinated authenticated protocol, not this unprotected stage.
    private static func rotationActivePublicKey(binding: IdentityRotationStagePolicy.Binding) throws -> String {
        guard let profile = SharedProfileStore.load(),
              profile.publicKey == binding.serverPublicKey, profile.requiredPSK == nil, profile.enrollmentAddress == nil, try !rotationRecordExists(enrollmentActivationAccount), try !rotationRecordExists(enrollmentNativeJournalAccount), try !rotationRecordExists(enrollmentBaselineAccount), try !rotationRecordExists(enrollmentNativeDispatchAccount), try !rotationRecordExists(enrollmentPublicCommitAccount), try !rotationRecordExists(enrollmentTerminalObservationAccount),
              try read(pskAccount) == nil, try read(boundPSKAccount) == nil,
              try read(pskStageAccount) == nil, try !rotationRecordExists(pskInstallationEvidenceAccount), try !rotationRecordExists(pskInstallationIntentAccount) else { throw KeychainError.invalidSecret }
        return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existingIdentity())
            .publicKey.rawRepresentation.base64EncodedString()
    }

    #if SECURITY_AGENT_PACKET_TUNNEL
    /// Extension-only isolated codec custody. Both mutation leases remain
    /// held until the codec is invalidated, even on throw. The trusted
    /// synchronous owner may exchange bounded local protocol steps only;
    /// do not suspend, block on network I/O, install routes or activate.
    static func withRotationCandidateProbe(expected: IdentityRotationOutcomePolicy.Expected,
        use: (BoringTunRotationProbe) throws -> Void) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        let intent = expected.intent
        let pin = try existingEnrollmentSigningPin(server: intent.binding.serverPublicKey,
            client: intent.binding.activePublicKey)
        guard let outcome = try readDeviceOnlyEnrollmentPin(rotationOutcomeAccount)
            else { throw IdentityRotationOutcomePolicy.Failure.missingRecord }
        func verifyOwner() throws {
            try Task.checkCancellation()
            _ = try IdentityRotationOutcomePolicy.recover(expected: expected, readPin: {
                let current = try existingEnrollmentSigningPin(server: intent.binding.serverPublicKey,
                    client: intent.binding.activePublicKey)
                guard current == pin else { throw IdentityRotationOutcomePolicy.Failure.pinChanged }
                return current
            }, verifyReservation: { try verifyRotationDispatchUnderLease(intent) }, readRecord: {
                guard let current = try readDeviceOnlyEnrollmentPin(rotationOutcomeAccount)
                    else { throw IdentityRotationOutcomePolicy.Failure.missingRecord }
                guard current == outcome else { throw IdentityRotationOutcomePolicy.Failure.conflictingRecord }
                return current
            })
        }
        try IdentityRotationStagePolicy.withCandidateSecret(binding: intent.binding,
            expectedCandidatePublicKey: intent.candidatePublicKey,
            readActivePublicKey: { try rotationActivePublicKey(binding: intent.binding) },
            readStage: { try read(rotationStageAccount) }, derivePublicKey: { secret in
                try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret)
                    .publicKey.rawRepresentation.base64EncodedString()
            }, verifyOwner: verifyOwner, use: { secret in
                let probe = try BoringTunRotationProbe(privateKey: secret,
                    serverKey: intent.binding.serverPublicKey)
                defer { probe.invalidate() }
                try use(probe)
            })
    }
    #endif

    /// Record a signed historical candidate-enrollment assertion under the
    /// same lease as stage/intent/dispatch. No activation or remote mutation.
    static func persistRotationOutcome(expected: IdentityRotationOutcomePolicy.Expected,
        assertionBytes: Data, signature: Data) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try IdentityRotationOutcomePolicy.persist(expected: expected, assertionBytes: assertionBytes,
            signature: signature, readPin: {
                try existingEnrollmentSigningPin(server: expected.intent.binding.serverPublicKey,
                    client: expected.intent.binding.activePublicKey)
            }, verifyReservation: { try verifyRotationDispatchUnderLease(expected.intent) },
            readRecord: { try readDeviceOnlyEnrollmentPin(rotationOutcomeAccount) },
            insertIfAbsent: { bytes in
                var q = try query(rotationOutcomeAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                switch SecItemAdd(q as CFDictionary, nil) {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                case let status: throw KeychainError.osStatus(status)
                }
            })
    }

    static func recoverRotationOutcome(expected: IdentityRotationOutcomePolicy.Expected)
        throws -> IdentityRotationOutcomePolicy.HistoricalEvidence {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        return try IdentityRotationOutcomePolicy.recover(expected: expected, readPin: {
            try existingEnrollmentSigningPin(server: expected.intent.binding.serverPublicKey,
                client: expected.intent.binding.activePublicKey)
        }, verifyReservation: { try verifyRotationDispatchUnderLease(expected.intent) },
        readRecord: { try readDeviceOnlyEnrollmentPin(rotationOutcomeAccount) })
    }

    private static func verifyRotationDispatchUnderLease(_ expected: IdentityRotationIntentPolicy.Intent) throws {
        try IdentityRotationDispatchPolicy.recover(expected,
            recoverIntent: { try recoverRotationIntent(binding: expected.binding, roster: expected.roster) },
            readReservation: { try read(rotationDispatchAccount) })
    }

    /// Local one-shot dispatch reservation, only for a future authenticated
    /// owner. Both credential locks and a clear preferences journal are
    /// required. This never sends, activates, revokes or deletes a key.
    static func reserveRotationDispatch(_ expected: IdentityRotationIntentPolicy.Intent) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
        try IdentityRotationDispatchPolicy.reserve(expected,
            recoverIntent: { try recoverRotationIntent(binding: expected.binding, roster: expected.roster) },
            readReservation: { try read(rotationDispatchAccount) },
            insertIfAbsent: { bytes in
                var q = try query(rotationDispatchAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                let status = SecItemAdd(q as CFDictionary, nil)
                switch status {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                default: throw KeychainError.osStatus(status)
                }
            })
    }

    /// Read-only historical local reservation, never a resend permission.
    static func recoverRotationDispatch(_ expected: IdentityRotationIntentPolicy.Intent) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try IdentityRotationDispatchPolicy.recover(expected,
            recoverIntent: { try recoverRotationIntent(binding: expected.binding, roster: expected.roster) },
            readReservation: { try read(rotationDispatchAccount) })
    }

    /// Persist only under the future authenticated owner's process fence.
    /// Separate device-only public metadata; never copy into QR or defaults.
    /// No dispatch or activation follows from successful local persistence.
    static func persistRotationIntent(_ intent: IdentityRotationIntentPolicy.Intent)
        throws -> IdentityRotationIntentPolicy.Intent {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        guard try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
        return try IdentityRotationIntentPolicy.persist(intent,
            readIntent: { try read(rotationIntentAccount) },
            recoverStage: { candidate in
                try recoverRotationCandidate(binding: intent.binding, expectedCandidatePublicKey: candidate)
            }, insertIfAbsent: { bytes in
                var q = try query(rotationIntentAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                let status = SecItemAdd(q as CFDictionary, nil)
                switch status {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                default: throw KeychainError.osStatus(status)
                }
            })
    }

    static func recoverRotationIntent(binding: IdentityRotationStagePolicy.Binding,
                                      roster: IdentityRotationIntentPolicy.RosterBinding)
        throws -> IdentityRotationIntentPolicy.Intent {
        try IdentityRotationIntentPolicy.recover(binding: binding, roster: roster,
            readIntent: { try read(rotationIntentAccount) },
            recoverStage: { candidate in
                try recoverRotationCandidate(binding: binding, expectedCandidatePublicKey: candidate)
            })
    }

    /// Future rotation owner only; not called by UI or PacketTunnel.
    /// The active identity remains immutable. No candidate can be activated
    /// or discarded until the authenticated rotation protocol is implemented.
    static func stageRotationCandidate(binding: IdentityRotationStagePolicy.Binding)
        throws -> IdentityRotationStagePolicy.Receipt {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        func publicKey(_ secret: Data) throws -> String {
            try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret)
                .publicKey.rawRepresentation.base64EncodedString()
        }
        // Any recorded intent (including a corrupt record) forbids the
        // pre-intent retry path. Repeated checks are not atomic exclusion.
        guard try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
        let receipt = try IdentityRotationStagePolicy.stage(
            binding: binding,
            readActivePublicKey: {
                guard try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
                return try rotationActivePublicKey(binding: binding)
            },
            readStage: { try read(rotationStageAccount) },
            generateCandidate: { Curve25519.KeyAgreement.PrivateKey().rawRepresentation },
            derivePublicKey: publicKey,
            insertIfAbsent: { bytes in
                var q = try query(rotationStageAccount)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                q[kSecAttrSynchronizable as String] = false
                let status = SecItemAdd(q as CFDictionary, nil)
                switch status {
                case errSecSuccess: return .inserted
                case errSecDuplicateItem: return .alreadyExists
                default: throw KeychainError.osStatus(status)
                }
            }
        )
        guard try read(rotationIntentAccount) == nil, try !rotationRecordExists(rotationDispatchAccount), try !rotationRecordExists(rotationOutcomeAccount) else { throw KeychainError.invalidSecret }
        return receipt
    }

    /// Read only, no candidate generation or Keychain mutation. The caller
    /// must still hold the authenticated cross-store transaction lease.
    private static func recoverRotationCandidate(binding: IdentityRotationStagePolicy.Binding,
                                         expectedCandidatePublicKey: String)
        throws -> IdentityRotationStagePolicy.Receipt {
        try IdentityRotationStagePolicy.recover(binding: binding,
            expectedCandidatePublicKey: expectedCandidatePublicKey,
            readActivePublicKey: { try rotationActivePublicKey(binding: binding) },
            readStage: { try read(rotationStageAccount) },
            derivePublicKey: { secret in
                try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret)
                    .publicKey.rawRepresentation.base64EncodedString()
            })
    }

    // PSKs must be provisioned to BOTH ends over an authenticated channel.
    // The QR handshake does not invent an unmatched PSK automatically.

    /// Persist an imported secret as an immutable generation-scoped Keychain
    /// item. This only stages a credential; it does not activate a profile or
    /// authorize PacketTunnel startup. Activation belongs to #340.
    static func storeImportedCredential(privateKey: Data, preSharedKey: Data?, serverPublicKey: String,
                                        binding: ImportedCredentialBinding,
                                        keychain: ImportedCredentialKeychainAdapter = SystemImportedCredentialKeychainAdapter()) throws {
        let lease = try acquireCredentialMutationLease()
        defer { withExtendedLifetime(lease) {} }
        try Task.checkCancellation()
        try requireCredentialStartupClear()
        let record = try ImportedCredentialRecordPolicy.make(privateKey: privateKey, preSharedKey: preSharedKey,
            serverPublicKey: serverPublicKey, binding: binding)
        let bytes = try ImportedCredentialRecordPolicy.encode(record)
        let account = importedCredentialAccountPrefix + binding.generationID.uuidString.lowercased()
        let q = ImportedCredentialKeychainItemPolicy.attributes(baseQuery: try query(account), bytes: bytes)
        let status = keychain.add(q)
        guard status == errSecSuccess || status == errSecDuplicateItem else {
            throw KeychainError.osStatus(status)
        }
        // Both a fresh insert and duplicate replay require exact persisted
        // readback. A partial/corrupt winner is quarantined by refusal; never
        // repair it with an update or delete.
        guard let existing = try readImportedCredentialRecord(account: account, keychain: keychain) else {
            throw KeychainError.invalidSecret
        }
        let recovered = try ImportedCredentialRecordPolicy.decode(
            existing, serverPublicKey: serverPublicKey, binding: binding
        )
        guard recovered.privateKey == privateKey, recovered.preSharedKey == preSharedKey else {
            throw KeychainError.invalidSecret
        }
        try Task.checkCancellation()
        try requireCredentialStartupClear()
    }

    /// Exact-generation read for the future typed PacketTunnel resolver.
    /// No fallback to the legacy iphone.privateKey or PSK accounts exists.
    static func importedCredential(privateKeyFor binding: ImportedCredentialBinding,
                                   serverPublicKey: String,
                                   keychain: ImportedCredentialKeychainAdapter = SystemImportedCredentialKeychainAdapter()) throws -> (privateKey: Data, preSharedKey: Data?) {
        let account = importedCredentialAccountPrefix + binding.generationID.uuidString.lowercased()
        guard let bytes = try readImportedCredentialRecord(account: account, keychain: keychain) else {
            throw KeychainError.missingSecret
        }
        do {
            return try ImportedCredentialRecordPolicy.decode(bytes, serverPublicKey: serverPublicKey, binding: binding)
        } catch {
            throw KeychainError.invalidSecret
        }
    }

    private static func readImportedCredentialRecord(account: String,
                                                          keychain: ImportedCredentialKeychainAdapter) throws -> Data? {
        let q = ImportedCredentialKeychainItemPolicy.readQuery(baseQuery: try query(account))
        let result = keychain.read(q)
        if result.status == errSecItemNotFound { return nil }
        guard result.status == errSecSuccess, let bytes = result.data else {
            if result.status != errSecSuccess { throw KeychainError.osStatus(result.status) }
            throw KeychainError.invalidSecret
        }
        return bytes
    }

}
