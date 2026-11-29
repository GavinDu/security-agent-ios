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
