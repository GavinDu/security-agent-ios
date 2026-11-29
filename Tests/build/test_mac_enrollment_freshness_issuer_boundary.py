from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class MacFreshnessIssuerBoundaryTests(unittest.TestCase):
    def test_challenge_specific_read_only_lease(self):
        src = (ROOT / "macos/AgentMac/MacEnrollmentFreshnessIssuer.swift").read_text()
        for token in ["owner.acquireFreshness(", "challenge: challenge", "MacEnrollmentReceiptEligibility.current(",
                      "response.grantBytes == eligible.grantBytes", "final == record",
                      "owner.initialInventory(", "owner.finishFreshness(", "owner.abortFreshness(", "readSigner(journal.serverPublicKey)",
                      "EnrollmentFreshnessGrant.signingMessage(", "VerifiedEnrollmentReceiptPolicy.signingMessage("]:
            self.assertIn(token, src)
        self.assertNotIn("owner.acquire(", src)
        self.assertNotIn("owner.apply(", src)
        self.assertNotIn("coordinator.prepare(", src)
        self.assertEqual(src.count("readSigner(journal.serverPublicKey)"), 2)
        self.assertNotIn("owner.release(", src)
        self.assertNotIn("protocol MacEnrollmentFreshnessOwner: MacPeerMutationOwner", src)
        self.assertIn("async -> MacFreshnessIssuanceResult", src)
        self.assertLess(src.index("let prepared = await underLease"), src.index("await owner.finishFreshness"))
        self.assertLess(src.index("await owner.abortFreshness"), src.index("await owner.finishFreshness"))
        self.assertIn("return .finished(disposition)", src)
        self.assertIn("signedPublicResponse: prepared.wire", src)
        for path in (ROOT / "macos/AgentMac").glob("*.swift"):
            if path.name != "MacEnrollmentFreshnessIssuer.swift":
                self.assertNotIn("MacEnrollmentFreshnessIssuer(", path.read_text())
        self.assertIn("mac_enrollment_freshness_issuer_smoke.swift", (ROOT / ".github/workflows/validate.yml").read_text())
