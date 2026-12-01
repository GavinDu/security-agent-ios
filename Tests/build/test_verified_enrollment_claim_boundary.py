from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]

class VerifiedEnrollmentClaimBoundaryTests(unittest.TestCase):
    def test_claim_is_insert_only_and_not_a_native_profile_mutation(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        claim = source.split("static func claimVerifiedEnrollmentReceipt", 1)[1].split("static func boundPreSharedKey", 1)[0]
        for token in ["wireguard.enrollment.claim.v1.", "verified.requestID.uuidString",
                      "SecItemAdd(", "errSecDuplicateItem", "kSecAttrSynchronizable",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "existingIdentity()",
                      "profile.publicKey == verified.serverPublicKey", "profile.requiredPSK == nil",
                      "read(pskAccount) == nil", "read(boundPSKAccount) == nil",
                      "read(pskStageAccount) == nil", "read(rotationStageAccount) == nil"]:
            self.assertIn(token, claim)
        for forbidden in ["SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save(", "startVPNTunnel("]:
            self.assertNotIn(forbidden, claim)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("claimVerifiedEnrollmentReceipt(", path.read_text())

    def test_exact_signature_context_and_persisted_winner_required(self):
        source = (ROOT / "Shared/VerifiedEnrollmentReceiptPolicy.swift").read_text()
        for token in ["Curve25519.Signing.PublicKey", "isValidSignature(", "signingMessage(receiptBytes:",
                      "decodeUntrusted(receiptBytes)", "matchesUntrustedContext(trust.expected)",
                      "trust.signingPublicKey != serverKey", "trust.signingPublicKey != clientKey",
                      "winner == verified.record", "result == .inserted"]:
            self.assertIn(token, source)
        self.assertTrue((ROOT / "Tests/iOS/VerifiedEnrollmentReceiptPolicyTests.swift").exists())

    def test_receipt_claim_rechecks_independent_persisted_signer(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        verify = source.split("static func verifyEnrollmentReceipt", 1)[1].split("static func claimVerifiedEnrollmentReceipt", 1)[0]
        self.assertIn("existingEnrollmentSigningPin(", verify)
        self.assertIn("trust: .init(signingPublicKey: pin", verify)
        claim = source.split("static func claimVerifiedEnrollmentReceipt", 1)[1].split("static func boundPreSharedKey", 1)[0]
        self.assertIn("client: verified.clientPublicKey) == verified.signingPublicKey", claim)
        pin = source.split("static func installEnrollmentSigningPin", 1)[1].split("private static func existingEnrollmentSigningPin", 1)[0]
        self.assertIn("SecItemAdd(", pin)
        self.assertIn("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", pin)
        self.assertNotIn("SecItemUpdate(", pin)
        self.assertNotIn("SecItemDelete(", pin)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("installEnrollmentSigningPin(", path.read_text())
        self.assertTrue((ROOT / "Tests/iOS/EnrollmentSigningPinPolicyTests.swift").exists())

    def test_historical_claim_recovery_is_read_only_and_independently_bound(self):
        source = (ROOT / "Shared/VerifiedEnrollmentReceiptPolicy.swift").read_text()
        recovery = source.split("static func recoverEvidence(", 1)[1].split("private struct ClaimRecord", 1)[0]
        for token in ("readPersistedPin()", "record.signingPublicKey == pin",
                      "trust: .init(signingPublicKey: pin, expected: expected)",
                      "verified.record == bytes", "after == bytes",
                      "return RecoveredEvidence(verified.receipt)"):
            self.assertIn(token, recovery)
        self.assertNotIn("insertIfAbsent", recovery)
        self.assertNotIn("return verified", recovery)
        store = (ROOT / "Shared/SecretStore.swift").read_text()
        wrapper = store.split("static func recoverEnrollmentClaimEvidence", 1)[1].split("static func acquireCredentialLifetimeLease", 1)[0]
        for token in ("acquireCredentialMutationLease()", "withExtendedLifetime(lease)",
                      "scope.requestID.uuidString.lowercased()", "freshnessPin(server:",
                      "EnrollmentOwnerIntentPolicy.recoverClaim(", "readDeviceOnlyEnrollmentPin(intentAccount)",
                      "readDeviceOnlyEnrollmentPin(claimAccount)"):
            self.assertIn(token, wrapper)
        reader = store.split("private static func readDeviceOnlyEnrollmentPin", 1)[1].split("static func installEnrollmentSigningPin", 1)[0]
        for token in ("SecItemCopyMatching", "kSecAttrSynchronizable as String] = false"):
            self.assertIn(token, reader)
        for forbidden in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete("):
            self.assertNotIn(forbidden, reader)
        for forbidden in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save("):
            self.assertNotIn(forbidden, wrapper)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("recoverEnrollmentClaimEvidence(", path.read_text())
