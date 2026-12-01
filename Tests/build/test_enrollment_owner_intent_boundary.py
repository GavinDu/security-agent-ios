from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]

class EnrollmentOwnerIntentBoundaryTests(unittest.TestCase):
    def test_real_keychain_wrapper_uses_device_only_insert_and_read_only_recovery(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        persist = source.split("static func persistEnrollmentOwnerIntent", 1)[1].split("static func recoverEnrollmentOwnerIntent", 1)[0]
        for token in ("acquireCredentialMutationLease()", "freshnessPin(server:", "readDeviceOnlyEnrollmentPin(account)",
                      "wireguard.enrollment.intent.v1.", "SecItemAdd(", "kSecAttrSynchronizable as String] = false",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"):
            self.assertIn(token, persist)
        recovery = source.split("static func recoverEnrollmentOwnerIntent", 1)[1].split("private static func enrollmentPinAccount", 1)[0]
        for token in ("acquireCredentialMutationLease()", "freshnessPin(server:", "readDeviceOnlyEnrollmentPin(account)"):
            self.assertIn(token, recovery)
        for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        for path in (ROOT / "ios").rglob("*.swift"):
            for token in ("persistEnrollmentOwnerIntent(", "recoverEnrollmentOwnerIntent("):
                self.assertNotIn(token, path.read_text())
