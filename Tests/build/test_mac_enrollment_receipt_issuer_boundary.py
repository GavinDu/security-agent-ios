from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class MacEnrollmentReceiptIssuerBoundaryTests(unittest.TestCase):
    def test_read_only_issuer_and_exact_context(self):
        src = (ROOT / "macos/AgentMac/MacEnrollmentReceiptIssuer.swift").read_text()
        for token in ["owner.acquire(", "owner.release(", "owner.initialInventory(", "journal.load()", "final == record", "MacEnrollmentReceiptEligibility.current(", "VerifiedEnrollmentReceiptPolicy.verify(", "Task.isCancelled"]:
            self.assertIn(token, src)
        self.assertNotIn("owner.apply(", src)
        self.assertNotIn("coordinator.prepare(", src)
        self.assertLess(src.index("let signed = await underLease"), src.index("await owner.release"))
        for path in (ROOT / "macos/AgentMac").glob("*.swift"):
            if path.name != "MacEnrollmentReceiptIssuer.swift":
                self.assertNotIn("MacEnrollmentReceiptIssuer(", path.read_text())
        self.assertIn("mac_enrollment_receipt_issuer_smoke.swift", (ROOT / ".github/workflows/validate.yml").read_text())
