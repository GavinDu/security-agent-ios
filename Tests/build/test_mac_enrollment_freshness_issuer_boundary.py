from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class MacFreshnessIssuerBoundaryTests(unittest.TestCase):
    def test_challenge_specific_read_only_lease(self):
        src = (ROOT / "macos/AgentMac/MacEnrollmentFreshnessIssuer.swift").read_text()
        for token in ["owner.acquireFreshness(", "challenge: challenge", "MacEnrollmentReceiptEligibility.current(",
                      "grantBytes == eligible.grantBytes", "response.verifies(eligible: eligible, expectedSigner: expectedSigner)", "final == record",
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

    def test_concrete_journal_signer_adapter_no_live_caller(self):
        source = (ROOT / "macos/AgentMac/MacEnrollmentFreshnessIssuer.swift").read_text()
        adapter = source.split("struct MacFreshnessJournalSignerAdapter", 1)[1]
        for token in ["journal.load()", "let observation = try capture()", "let signer = try readSigner()",
                      "signer == expectedSigner", "guard try journal.load() == record",
                      "MacPeerOwnerRequestFrame.encodeFreshness(", "reconstructed == authorizedFrame",
                      "guard try observe() == initial", "response.verifies(", "ContinuousClock().now < deadline"]:
            self.assertIn(token, adapter)
        self.assertEqual(adapter.count("guard try observe() == initial"), 2)
        self.assertLess(adapter.index("reconstructed == authorizedFrame"), adapter.index("let record = try journal.load()"))
        self.assertLess(adapter.index("reconstructed == authorizedFrame"), adapter.index("let observation = try capture()"))
        for token in ["journal.bootstrap(", "journal.replace(", "commission(", "owner.release(", "UnixStream", "Task {"]:
            self.assertNotIn(token, adapter)
        store = (ROOT / "macos/AgentMac/MacEnrollmentSignerStore.swift").read_text()
        factory = store.split("static func freshnessAdapter(", 1)[1].split("static func sign(", 1)[0]
        self.assertIn("try existing(server: journal.serverPublicKey, expectedSigner: expectedSigner,", factory)
        self.assertIn("readVerifiedServer: readVerifiedServer", factory)
        self.assertIn("authorizedFrame: authorizedFrame", factory)
        self.assertIn("try signFresh(eligible, expectedSigner: pin)", factory)
        self.assertNotIn("commission(", factory)
        for path in (ROOT / "macos/AgentMac").glob("*.swift"):
            if path.name != "MacEnrollmentSignerStore.swift":
                self.assertNotIn("freshnessAdapter(", path.read_text())
