from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class FreshEnrollmentWireBoundaryTests(unittest.TestCase):
    def test_bounded_wire_and_consumed_before_decode(self):
        src = (ROOT / "Shared/EnrollmentReceiptFreshnessPolicy.swift").read_text()
        for token in ["maxBytes = 8192", "grantSignature.count == 64", "receiptSignature.count == 64",
                      "response.canonicalBytes() == bytes", "EnrollmentFreshnessResponseWire.parse(bytes)"]:
            self.assertIn(token, src)
        method = src.split("func verifyWire(", 1)[1].split("private func consume()", 1)[0]
        self.assertLess(method.index("try consume()"), method.index("EnrollmentFreshnessResponseWire.parse(bytes)"))
        # The owner now consumes the encoded response instead of exposing it
        # after release. Check both encoding/dispatch and the received bytes.
        issuer = (ROOT / "macos/AgentMac/MacEnrollmentFreshnessIssuer.swift").read_text()
        smoke = (ROOT / "Tests/build/mac_enrollment_freshness_issuer_smoke.swift").read_text()
        self.assertIn("let wire = response.canonicalWireBytes()", issuer)
        self.assertIn("return Prepared(record: final, observation: after, wire: wire)", issuer)
        self.assertIn("signedPublicResponse: prepared.wire", issuer)
        self.assertIn("let wire = await owner.deliveredWire()!", smoke)
        self.assertIn("wire = signedPublicResponse", smoke)
        self.assertIn("session.verifyWire(wire, readPersistedPin:", smoke)
        self.assertNotIn("owner.release(", issuer)
        self.assertIn("async -> MacFreshnessIssuanceResult", issuer)

    def test_local_readback_no_write_or_live_caller(self):
        src = (ROOT / "Shared/SecretStore.swift").read_text()
        scope = src.split("private static func freshnessPin", 1)[1].split("static func claimVerifiedEnrollmentReceipt", 1)[0]
        for token in ["existingIdentity()", "profile.publicKey == server", "profile.requiredPSK == nil",
                      "read(pskAccount) == nil", "read(boundPSKAccount) == nil", "read(pskStageAccount) == nil",
                      "read(rotationStageAccount) == nil", "existingEnrollmentSigningPin(", "session.verifyWire("]:
            self.assertIn(token, scope)
        for token in ["SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save(", "startVPNTunnel("]:
            self.assertNotIn(token, scope)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("beginEnrollmentFreshness(", path.read_text())
            self.assertNotIn("verifyFreshEnrollmentResponse(", path.read_text())
