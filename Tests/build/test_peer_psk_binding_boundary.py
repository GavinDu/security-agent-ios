from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PeerPSKBindingBoundaryTests(unittest.TestCase):
    def test_transport_uses_exact_codec_identity_before_allocation(self):
        source = (ROOT / "ios/PacketTunnel/BoringTunTransport.swift").read_text()
        self.assertNotIn("SharedKeychain.optionalPreSharedKey()", source)
        self.assertIn("serverPublicKey: profile.publicKey, clientPrivateKey: secret", source)
        self.assertLess(source.index("SharedKeychain.boundPreSharedKey("), source.index("codec = try BoringTunCodec("))
        keychain = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn("private static func optionalPreSharedKey()", keychain)
        self.assertIn('boundPSKAccount = "wireguard.preSharedKey.bound.v1"', keychain)
        self.assertIn("guard !legacyPresent else", keychain)
        self.assertIn("read(boundPSKAccount)", keychain)
        self.assertIn("PeerPSKBindingPolicy.select(", keychain)

    def test_regression_checks_wired(self):
        workflow = (ROOT / ".github/workflows/validate.yml").read_text()
        self.assertIn("peer_psk_binding_smoke.swift", workflow)
        self.assertTrue((ROOT / "Tests/iOS/PeerPSKBindingPolicyTests.swift").exists())

    def test_initial_stage_is_separate_insert_only_and_not_transport_visible(self):
        keychain = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn('pskStageAccount = "wireguard.preSharedKey.stage.v1"', keychain)
        stage = keychain.split("static func stageInitialPreSharedKey(", 1)[1].split("static func stageRotationCandidate(", 1)[0]
        for expected in ("read(pskAccount) == nil", "read(boundPSKAccount) == nil",
                         "read(rotationStageAccount) == nil", "existingIdentity()",
                         "profile.publicKey == serverPublicKey", "profile.requiredPSK == nil",
                         "query(pskStageAccount)", "SecItemAdd(", "errSecDuplicateItem",
                         "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable"):
            self.assertIn(expected, stage)
        self.assertNotIn("SecItemUpdate(", stage)
        self.assertNotIn("SecItemDelete(", stage)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("stageInitialPreSharedKey(", path.read_text())
        select = keychain.split("static func boundPreSharedKey(", 1)[1].split("static func stageInitialPreSharedKey(", 1)[0]
        self.assertNotIn("read(pskStageAccount)", select)
        self.assertEqual(select.count("pskStageExists()"), 2)
        self.assertIn("pendingStagePresent: pendingStage", select)
        presence = keychain.split("private static func pskStageExists()", 1)[1].split("static func boundPreSharedKey(", 1)[0]
        self.assertIn("kSecReturnData as String] = false", presence)
        self.assertIn("SecItemCopyMatching(q as CFDictionary, nil)", presence)
        recovery = keychain.split("static func recoverInitialPreSharedKey(", 1)[1].split("private static func verifyInitialPSKLocalState(", 1)[0]
        self.assertIn("PeerPSKBindingPolicy.recoverInitial(", recovery)
        self.assertIn("read(pskStageAccount)", recovery)
        for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete("):
            self.assertNotIn(token, recovery)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("recoverInitialPreSharedKey(", path.read_text())

    def test_confidential_envelope_is_native_only_and_not_live(self):
        source = (ROOT / "Shared/PeerPSKConfidentialEnvelope.swift").read_text()
        for expected in ("import CryptoKit", "HKDF<SHA256>.deriveKey", "ChaChaPoly.seal",
                         "ChaChaPoly.open", "try consume(.recipient)", "wire.count == Self.wireBytes",
                         "authenticatedExporter", "try stage(context.serverPublicKey"):
            self.assertIn(expected, source)
        self.assertNotIn("UserDefaults", source)
        self.assertNotIn("SecItem", source)
        for directory in ("ios", "macos"):
            for path in (ROOT / directory).rglob("*.swift"):
                if path != ROOT / "macos/AgentMac/MacPSKIssuerSession.swift":
                    self.assertNotIn("PeerPSKConfidentialEnvelope(", path.read_text())
        self.assertIn("peer_psk_confidential_envelope_smoke.swift",
                      (ROOT / ".github/workflows/validate.yml").read_text())
        self.assertTrue((ROOT / "Tests/iOS/PeerPSKConfidentialEnvelopeTests.swift").exists())

    def test_authenticated_envelope_uses_private_fresh_keychain_stage(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        entry = source.split("static func stageAuthenticatedInitialPSKEnvelope(", 1)[1].split("private static func stageInitialPreSharedKey(", 1)[0]
        self.assertIn("role: .recipient", entry)
        self.assertIn("envelope.openAndStageConfirmed(wire)", entry)
        self.assertIn("stageInitialPreSharedKey(", entry)
        stage = source.split("private static func stageInitialPreSharedKey(", 1)[1].split("static func recoverInitialPreSharedKey(", 1)[0]
        for token in ("acquireCredentialMutationLease()", "mode: .freshEnvelope", "Task.checkCancellation()", "status == errSecDuplicateItem", "StageError.alreadyStaged"):
            self.assertIn(token, stage)
        self.assertNotIn("errSecSuccess || status == errSecDuplicateItem", stage)
        recovery = source.split("static func recoverInitialPreSharedKey(", 1)[1].split("private static func verifyInitialPSKLocalState(", 1)[0]
        self.assertIn("acquireCredentialMutationLease()", recovery)
        self.assertIn("withExtendedLifetime(lease)", recovery)
        for directory in ("ios", "macos"):
            for path in (ROOT / directory).rglob("*.swift"):
                self.assertNotIn("stageAuthenticatedInitialPSKEnvelope(", path.read_text())

    def test_stage_confirmation_is_domain_separated_and_after_durable_stage(self):
        source = (ROOT / "Shared/PeerPSKConfidentialEnvelope.swift").read_text()
        confirmed = source.split("func openAndStageConfirmed(", 1)[1]
        self.assertLess(confirmed.index("try stage(context.serverPublicKey"), confirmed.index("HMAC<SHA256>.authenticationCode"))
        for token in ("confirmationKey(plaintext)", "confirmationMessage(wire)", "return StagedAcknowledgment"):
            self.assertIn(token, confirmed)
        verify = source.split("func verifyStagedAcknowledgment(", 1)[1].split("func openAndStage(", 1)[0]
        self.assertLess(verify.index("pendingConfirmation = nil"), verify.index("HMAC<SHA256>.isValidAuthenticationCode"))
        self.assertIn("confirmationMessage(pending.wire)", verify)
        self.assertIn("security-agent/psk-stage-ack/client-to-server/v1", source)
        self.assertNotIn("UserDefaults", source)

    def test_signed_psk_installation_evidence_is_historical_and_fenced(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        persist = source.split("static func persistPSKInstallationEvidence", 1)[1].split("static func recoverPSKInstallationEvidence", 1)[0]
        for token in ("acquireCredentialMutationLease()", "verifyInitialPSKLocalState(", "existingEnrollmentSigningPin(",
                      "readDeviceOnlyEnrollmentPin(pskStageAccount)", "SecItemAdd(", "kSecAttrSynchronizable as String] = false"):
            self.assertIn(token, persist)
        recovery = source.split("static func recoverPSKInstallationEvidence", 1)[1].split("private static func rotationActivePublicKey", 1)[0]
        self.assertIn("HistoricalEvidence", recovery)
        self.assertNotIn("SecItemAdd(", recovery)
        presence = source.split("private static func pskStageExists()", 1)[1].split("static func boundPreSharedKey(", 1)[0]
        self.assertIn("rotationRecordExists(pskInstallationEvidenceAccount)", presence)
        policy = (ROOT / "Shared/PeerPSKInstallationEvidencePolicy.swift").read_text()
        for token in ("key.isValidSignature", "HMAC<SHA256>.isValidAuthenticationCode", "assertion.expected == expected",
                      "try readStage() == stage", "try readPin() == pin"):
            self.assertIn(token, policy)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("persistPSKInstallationEvidence(", path.read_text())

    def test_installation_evidence_requires_preexisting_independent_intent(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reservePSKInstallationIntent", 1)[1].split("private static func verifyPSKInstallationIntentUnderLease", 1)[0]
        self.assertIn("acquireCredentialMutationLease()", reserve)
        self.assertIn("PeerPSKInstallationIntentPolicy.reserve(", reserve)
        self.assertIn("SecItemAdd(", reserve)
        self.assertIn("readDeviceOnlyEnrollmentPin(pskInstallationIntentAccount)", reserve)
        persist = source.split("static func persistPSKInstallationEvidence", 1)[1].split("static func recoverPSKInstallationEvidence", 1)[0]
        recovery = source.split("static func recoverPSKInstallationEvidence", 1)[1].split("private static func rotationActivePublicKey", 1)[0]
        for method in (persist, recovery):
            self.assertIn("verifyPSKInstallationIntentUnderLease(expected)", method)
        policy = (ROOT / "Shared/PeerPSKInstallationIntentPolicy.swift").read_text()
        for token in ("HKDF<SHA256>.deriveKey", "HMAC<SHA256>.authenticationCode",
                      "try readStage() == stage", "try readPin() == pin", "Failure.alreadyReserved"):
            self.assertIn(token, policy)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reservePSKInstallationIntent(", path.read_text())

    def test_mac_issuer_stages_before_encryption_and_confirms_under_owner(self):
        policy = (ROOT / "macos/AgentMac/MacPSKIssuerSession.swift").read_text()
        self.assertLess(policy.index("PeerPSKBindingPolicy.stageInitial("), policy.index("await envelope.seal(secret)"))
        self.assertIn("mode: .freshEnvelope", policy)
        self.assertIn("PeerPSKBindingPolicy.recoverInitial(", policy)
        self.assertIn("phase = .terminal", policy)
        self.assertIn("try checkStage(exact)", policy)
        store = (ROOT / "macos/AgentMac/MacPSKIssuerStore.swift").read_text()
        for token in ("kSecUseDataProtectionKeychain", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
                      "kSecAttrSynchronizable as String: false", "SecItemAdd(", "errSecDuplicateItem"):
            self.assertIn(token, store)
        for token in ("SecItemUpdate(", "SecItemDelete(", "UserDefaults"):
            self.assertNotIn(token, store)
        self.assertIn("mac_psk_issuer_smoke.swift", (ROOT / ".github/workflows/validate.yml").read_text())

    def test_mac_installation_assertion_requires_ack_and_independent_readback(self):
        source = (ROOT / "macos/AgentMac/MacPSKIssuerSession.swift").read_text()
        attest = source.split("func confirmAndAttestInstallation(", 1)[1]
        for token in ("try await confirmStage(code)", "expected.requirement == receipt.requirement",
                      "expected.challenge != context.challenge", "try readInstalledProof(expected)",
                      "PeerPSKInstallationEvidencePolicy.acceptsProof(", "try observe() == proof",
                      "try checkStage(exact)", "signingKey.signature"):
            self.assertIn(token, attest)
        self.assertLess(attest.index("try await confirmStage(code)"), attest.index("try readInstalledProof(expected)"))
        self.assertLess(attest.index("let proof = try observe()"), attest.index("signingKey.signature"))
        for token in ("SecItemAdd(", "SecItemDelete(", "UserDefaults", "PeerPSKInstallationEvidencePolicy.makeProof("):
            self.assertNotIn(token, attest)
        for path in (ROOT / "macos").rglob("*.swift"):
            if path.name != "MacPSKIssuerSession.swift":
                self.assertNotIn("confirmAndAttestInstallation(", path.read_text())
