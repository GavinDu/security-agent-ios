from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class IdentityRotationStageBoundaryTests(unittest.TestCase):
    def test_separate_insert_only_secret_account(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        stage = source.split("static func stageRotationCandidate", 1)[1]
        self.assertIn('rotationStageAccount = "iphone.rotation.stage.v1"', source)
        self.assertIn("query(rotationStageAccount)", stage)
        self.assertIn("SecItemAdd(", stage)
        self.assertIn("errSecDuplicateItem", stage)
        self.assertIn("existingIdentity()", source)
        self.assertIn("rotationActivePublicKey(binding: binding)", stage)
        self.assertNotIn("SecItemUpdate", source)
        self.assertNotIn("SecItemDelete", stage)
        self.assertNotIn("UserDefaults(", source)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("stageRotationCandidate(", path.read_text())

    def test_tests_are_wired(self):
        workflow = (ROOT / ".github/workflows/validate.yml").read_text()
        self.assertIn("identity_rotation_stage_smoke.swift", workflow)
        self.assertTrue((ROOT / "Tests/iOS/IdentityRotationStagePolicyTests.swift").exists())

    def test_recovery_cannot_write_and_both_paths_gate_psk_and_profile(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        gate = source.split("private static func rotationActivePublicKey", 1)[1].split("static func stageRotationCandidate", 1)[0]
        for expected in ("SharedProfileStore.load()", "profile.publicKey == binding.serverPublicKey",
                         "profile.requiredPSK == nil", "read(pskAccount) == nil",
                         "read(boundPSKAccount) == nil", "read(pskStageAccount) == nil"):
            self.assertIn(expected, gate)
        recovery = source.split("static func recoverRotationCandidate", 1)[1]
        self.assertIn("IdentityRotationStagePolicy.recover(", recovery)
        self.assertIn("expectedCandidatePublicKey: expectedCandidatePublicKey", recovery)
        policy = (ROOT / "Shared/IdentityRotationStagePolicy.swift").read_text()
        stable = policy.split("private static func verifyStable(", 1)[1].split("private static func verify(", 1)[0]
        self.assertIn("receipt.candidatePublicKey != expectedCandidate", stable)
        self.assertIn("guard after == data", stable)
        self.assertIn("guard try readActivePublicKey() == binding.activePublicKey", stable)
        self.assertIn("rotationActivePublicKey(binding: binding)", recovery)
        self.assertNotIn("SecItemAdd(", recovery)
        self.assertNotIn("generateCandidate:", recovery)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("recoverRotationCandidate(", path.read_text())

    def test_public_intent_is_insert_only_and_preintent_retry_is_fenced(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn('rotationIntentAccount = "iphone.rotation.intent.v1"', source)
        persist = source.split("static func persistRotationIntent", 1)[1].split("static func recoverRotationIntent", 1)[0]
        for expected in ("SecItemAdd", "errSecDuplicateItem", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
                         "kSecAttrSynchronizable as String] = false", "recoverRotationCandidate"):
            self.assertIn(expected, persist)
        recovery = source.split("static func recoverRotationIntent", 1)[1].split("static func stageRotationCandidate", 1)[0]
        self.assertNotIn("SecItemAdd", recovery)
        stage = source.split("static func stageRotationCandidate", 1)[1].split("static func recoverRotationCandidate", 1)[0]
        self.assertGreaterEqual(stage.count("read(rotationIntentAccount) == nil"), 3)
        self.assertIn("private static func recoverRotationCandidate", source)
        for path in (ROOT / "ios").rglob("*.swift"):
            for name in ("persistRotationIntent(", "recoverRotationIntent("):
                self.assertNotIn(name, path.read_text())

    def test_ordinary_tunnel_checks_presence_before_codec_and_after_routes(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        presence = source.split("private static func rotationRecordExists", 1)[1].split("static func requireCredentialStartupClear", 1)[0]
        self.assertIn("kSecReturnData as String] = false", presence)
        self.assertIn("SecItemCopyMatching(q as CFDictionary, nil)", presence)
        self.assertIn("case errSecItemNotFound: return false", presence)
        self.assertIn("default: throw", presence)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        for expected in ("rotationRecordExists(rotationStageAccount)", "rotationRecordExists(rotationIntentAccount)", "pskStageExists()"):
            self.assertIn(expected, gate)
        self.assertNotIn("read(rotationStageAccount)", gate)
        transport = (ROOT / "ios/PacketTunnel/BoringTunTransport.swift").read_text()
        token = "try SharedKeychain.requireCredentialStartupClear()"
        self.assertEqual(transport.count(token), 4)
        self.assertLess(transport.index(token), transport.index("self.dnsResolver.resolve("))
        resolved = transport.split("private func startResolved(", 1)[1]
        self.assertLess(resolved.index(token), resolved.index("SharedKeychain.existingIdentity()"))
        self.assertIn(token, resolved.split("SharedKeychain.boundPreSharedKey(", 1)[1].split("codec = try BoringTunCodec(", 1)[0])
        callback = resolved.split("provider.setTunnelNetworkSettings(settings)", 1)[1].split("self.connect(host:", 1)[0]
        self.assertIn(token, callback)
        self.assertIn("self.fail(error)", callback)

    def test_cooperating_writers_and_transport_hold_same_lifetime_lease(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        for name, end in (
            ("stageInitialPreSharedKey", "recoverInitialPreSharedKey"),
            ("persistRotationIntent", "recoverRotationIntent"),
            ("stageRotationCandidate", "recoverRotationCandidate"),
        ):
            body = source.split("static func " + name, 1)[1].split("static func " + end, 1)[0]
            self.assertLess(body.index("acquireCredentialMutationLease()"), body.index("SecItemAdd"))
            self.assertIn("defer { withExtendedLifetime(lease) {} }", body)
        transport = (ROOT / "ios/PacketTunnel/BoringTunTransport.swift").read_text()
        self.assertLess(transport.index("self.credentialLease = try"), transport.index("requireCredentialStartupClear()"))
        teardown = transport.split("private func teardown()", 1)[1]
        self.assertLess(teardown.index("codec = nil"), teardown.index("credentialLease = nil"))
        self.assertEqual(transport.count("credentialLease = nil"), 1)
        lock = (ROOT / "Shared/CredentialLifetimeLease.swift").read_text()
        for token in ("O_NOFOLLOW", "O_CLOEXEC", "LOCK_EX | LOCK_NB", "Darwin.fstat", "Darwin.lstat", "Darwin.close"):
            self.assertIn(token, lock)
        self.assertNotIn("unlink(", lock)
        self.assertIn("credential_lifetime_lease_smoke.swift", (ROOT / ".github/workflows/validate.yml").read_text())

    def test_all_current_identity_pin_and_claim_inserts_are_excluded(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        identity = source.split("static func createIdentityIfNeeded()", 1)[1].split("static func publicKeyBase64()", 1)[0]
        lease = identity.index("acquireCredentialMutationLease()")
        self.assertLess(identity.index("return existing"), lease)
        self.assertIn("if let existing = try read(identityAccount)", identity[lease:])
        self.assertLess(lease, identity.index("requireCredentialStartupClear()"))
        self.assertLess(identity.index("requireCredentialStartupClear()"), identity.index("Curve25519.KeyAgreement.PrivateKey()"))
        self.assertIn("read(boundPSKAccount) == nil", identity[lease:])
        self.assertIn("defer { withExtendedLifetime(lease) {} }", identity)
        for name, end in (
            ("installEnrollmentSigningPin", "private static func existingEnrollmentSigningPin"),
            ("claimVerifiedEnrollmentReceipt", "static func acquireCredentialLifetimeLease"),
        ):
            body = source.split("static func " + name, 1)[1].split(end, 1)[0]
            self.assertLess(body.index("acquireCredentialMutationLease()"), body.index("SecItemAdd("))
            self.assertIn("defer { withExtendedLifetime(lease) {} }", body)
            self.assertIn("read(rotationIntentAccount) == nil", body)
        freshness = source.split("private static func freshnessPin", 1)[1].split("static func beginEnrollmentFreshness", 1)[0]
        self.assertIn("read(rotationIntentAccount) == nil", freshness)
        lock = (ROOT / "Shared/CredentialLifetimeLease.swift").read_text()
        self.assertIn("guard flock(fd, LOCK_EX | LOCK_NB) == 0", lock)
        self.assertNotIn("guard Darwin.flock(", lock)

    def test_shutdown_retains_lease_until_exact_native_acknowledgements(self):
        transport = (ROOT / "ios/PacketTunnel/BoringTunTransport.swift").read_text()
        settings = transport.split("guard let drain = credentialLease, drain.beginSettings()", 1)[1].split("private func armStartupDeadline", 1)[0]
        self.assertLess(settings.index("drain.settingsCompleted()"), settings.index("self.lifecycle.matches(epoch)"))
        connection = transport.split("guard let drain = credentialLease, drain.beginConnection(connection)", 1)[1].split("private func connectionChanged", 1)[0]
        self.assertLess(connection.index("drain.connectionCancelled(connection)"), connection.index("self.lifecycle.matches(epoch)"))
        teardown = transport.split("private func teardown()", 1)[1]
        self.assertNotIn("udp?.stateUpdateHandler = nil", teardown)
        self.assertLess(teardown.index("codec = nil"), teardown.index("credentialLease?.retire()"))
        self.assertLess(teardown.index("credentialLease?.retire()"), teardown.index("credentialLease = nil"))
        barrier = (ROOT / "Shared/CredentialShutdownBarrier.swift").read_text()
        self.assertIn("guard connection === exact", barrier)
        self.assertIn("quarantine = self", barrier)
        self.assertIn("guard retired, !settingsPending, connection == nil", barrier)
        self.assertIn("lease = nil", barrier)

    def test_rotation_dispatch_reservation_is_fenced_and_not_a_live_caller(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reserveRotationDispatch", 1)[1].split("static func recoverRotationDispatch", 1)[0]
        self.assertLess(reserve.index("acquireCredentialMutationLease()"), reserve.index("SecItemAdd("))
        self.assertIn("kSecAttrSynchronizable as String] = false", reserve)
        self.assertIn("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", reserve)
        recovery = source.split("static func recoverRotationDispatch", 1)[1].split("static func persistRotationIntent", 1)[0]
        self.assertNotIn("SecItemAdd", recovery)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(rotationDispatchAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveRotationDispatch(", path.read_text())

    def test_signed_rotation_outcome_is_insert_only_historical_and_startup_blocked(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn('rotationOutcomeAccount = "iphone.rotation.outcome.v1"', source)
        persist = source.split("static func persistRotationOutcome", 1)[1].split("static func recoverRotationOutcome", 1)[0]
        for token in ("acquireCredentialMutationLease()", "existingEnrollmentSigningPin(", "verifyRotationDispatchUnderLease(expected.intent)",
                      "readDeviceOnlyEnrollmentPin(rotationOutcomeAccount)", "SecItemAdd(", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"):
            self.assertIn(token, persist)
        recovery = source.split("static func recoverRotationOutcome", 1)[1].split("private static func verifyRotationDispatchUnderLease", 1)[0]
        self.assertIn("acquireCredentialMutationLease()", recovery)
        self.assertIn("IdentityRotationOutcomePolicy.HistoricalEvidence", recovery)
        self.assertNotIn("SecItemAdd(", recovery)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(rotationOutcomeAccount)", gate)
        policy = (ROOT / "Shared/IdentityRotationOutcomePolicy.swift").read_text()
        self.assertIn("key.isValidSignature", policy)
        self.assertIn("assertion.expected == expected", policy)
        self.assertIn("oldPeerRetained", policy)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("persistRotationOutcome(", path.read_text())

    def test_candidate_probe_is_extension_only_and_invalidated_before_lease_release(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        scoped = source.split("#if SECURITY_AGENT_PACKET_TUNNEL", 1)[1].split("#endif", 1)[0]
        for token in ("acquireCredentialMutationLease()", "IdentityRotationOutcomePolicy.recover(",
                      "verifyRotationDispatchUnderLease(intent)", "withCandidateSecret(", "defer { probe.invalidate() }",
                      "defer { withExtendedLifetime(lease) {} }"):
            self.assertIn(token, scoped)
        self.assertNotIn("SecItemAdd(", scoped)
        self.assertNotIn("async", scoped)
        self.assertNotIn("await ", scoped)
        self.assertIn("SECURITY_AGENT_PACKET_TUNNEL", (ROOT / "Project.swift").read_text())
        probe = (ROOT / "ios/PacketTunnel/BoringTunRotationProbe.swift").read_text()
        for token in ("BoringTunCodec(privateKey:", "codec = nil", "codec.hasAuthenticatedHandshake",
                      "response.count == 92", "phase = .terminal"):
            self.assertIn(token, probe)
        for token in ("setTunnelNetworkSettings", "NWConnection", "encapsulate(", "SharedProfileStore.save"):
            self.assertNotIn(token, probe)
