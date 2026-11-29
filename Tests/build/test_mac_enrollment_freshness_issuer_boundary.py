from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class MacFreshnessIssuerBoundaryTests(unittest.TestCase):
    def test_challenge_specific_read_only_lease(self):
        src = (ROOT / "macos/AgentMac/MacEnrollmentFreshnessIssuer.swift").read_text()
        for token in ["owner.acquireFreshness(", "challenge: challenge", "MacEnrollmentReceiptEligibility.current(",
                      "response.grantBytes == eligible.grantBytes", "final == record",
                      "owner.initialInventory(", "owner.release(", "readSigner(journal.serverPublicKey)",
                      "EnrollmentFreshnessGrant.signingMessage(", "VerifiedEnrollmentReceiptPolicy.signingMessage("]:
            self.assertIn(token, src)
        self.assertNotIn("owner.acquire(", src)
        self.assertNotIn("owner.apply(", src)
        self.assertNotIn("coordinator.prepare(", src)
        self.assertEqual(src.count("readSigner(journal.serverPublicKey)"), 2)
        self.assertLess(src.index("let response = await underLease"), src.index("await owner.release"))
        for path in (ROOT / "macos/AgentMac").glob("*.swift"):
            if path.name != "MacEnrollmentFreshnessIssuer.swift":
                self.assertNotIn("MacEnrollmentFreshnessIssuer(", path.read_text())
        self.assertIn("mac_enrollment_freshness_issuer_smoke.swift", (ROOT / ".github/workflows/validate.yml").read_text())
