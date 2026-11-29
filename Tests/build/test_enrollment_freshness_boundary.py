from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class EnrollmentFreshnessBoundaryTests(unittest.TestCase):
    def test_one_shot_monotonic_independent_grant(self):
        src = (ROOT / "Shared/EnrollmentReceiptFreshnessPolicy.swift").read_text()
        for token in ["SystemRandomNumberGenerator()", "ContinuousClock", "advanced(by: .seconds(30))",
                      "spent = true", "grant.nonce == challenge.nonce", "grant.requestID == challenge.requestID",
                      "grant.serverPublicKey == challenge.serverPublicKey", "grant.clientPublicKey == challenge.clientPublicKey",
                      "canonicalBytes() == bytes", "readPersistedPin() == signer", "expected: grant.expected",
                      "security-agent.enrollment-freshness-grant.v1", "key.isValidSignature("]:
            self.assertIn(token, src)
        self.assertLess(src.index("spent = true"), src.index("EnrollmentFreshnessGrant.parse(grantBytes)"))
        for token in ["SecItemAdd(", "SharedProfileStore.save(", "startVPNTunnel(", "signature(for:"]:
            self.assertNotIn(token, src)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("EnrollmentReceiptFreshnessSession(", path.read_text())
        self.assertTrue((ROOT / "Tests/iOS/EnrollmentReceiptFreshnessTests.swift").exists())
