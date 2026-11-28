from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]

class SharedEnrollmentEnvelopeTests(unittest.TestCase):
    def test_shared_codec_and_persisted_pin(self):
        codec = (ROOT / "Shared/MacSignedEnrollmentReceipt.swift").read_text()
        mac = (ROOT / "macos/AgentMac/MacEnrollmentReceiptIssuer.swift").read_text()
        store = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertNotIn("struct MacSignedEnrollmentReceipt", mac)
        self.assertNotIn("MacEnrollmentSignerPolicy", codec)
        for token in ["maxWireBytes = 4096", "parseCanonical(", "canonicalWireBytes() == bytes", "verifyWire(", "VerifiedEnrollmentReceiptPolicy.verify(", "trust: trust"]:
            self.assertIn(token, codec)
        method = store.split("static func verifyEnrollmentReceiptEnvelope", 1)[1].split("static func claimVerifiedEnrollmentReceipt", 1)[0]
        for token in ["existingEnrollmentSigningPin(", "expected.serverPublicKey", "expected.clientPublicKey", "MacSignedEnrollmentReceipt.verifyWire(", "signingPublicKey: pin"]:
            self.assertIn(token, method)
        for token in ["SecItemAdd(", "SecItemDelete(", "SharedProfileStore.save(", "startVPNTunnel("]:
            self.assertNotIn(token, method)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("verifyEnrollmentReceiptEnvelope(", path.read_text())
        self.assertIn("Shared/MacSignedEnrollmentReceipt.swift", (ROOT / ".github/workflows/validate.yml").read_text())
