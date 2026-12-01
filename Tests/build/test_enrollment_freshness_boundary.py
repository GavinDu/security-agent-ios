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

    def test_stream_consumes_before_io_and_verifies_only_after_exact_eof(self):
        src = (ROOT / "Shared/EnrollmentReceiptFreshnessPolicy.swift").read_text()
        stream = src.split("func verifyStream(", 1)[1].split("private func consume()", 1)[0]
        self.assertLess(stream.index("try consume()"), stream.index("try await send(challenge, deadline)"))
        self.assertLess(stream.index("count <= UInt32(EnrollmentFreshnessResponseWire.maxBytes)"), stream.index("var payload = Data()"))
        self.assertLess(stream.index("guard trailing == nil"), stream.index("return try verifyConsumed"))
        self.assertIn("chunk.count <= maximum", stream)
        self.assertIn("!chunk.isEmpty", stream)
        self.assertIn("now() < deadline, !Task.isCancelled", stream)
        store = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn("session.verifyStream(send: send, read: read", store)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("verifyFreshEnrollmentStream(", path.read_text())

    def test_authorized_stream_binds_exact_owner_request_and_expected_receipt(self):
        source = (ROOT / "Shared/EnrollmentReceiptFreshnessPolicy.swift").read_text()
        authorized = source.split("func verifyAuthorizedStream(", 1)[1].split("private func checkStreamTime()", 1)[0]
        for token in ("expected.requestID == challenge.requestID", "MacPeerOwnerRequestFrame.encodeFreshness(",
                      "expectedRevision: expected.revision - 1", "nonce: challenge.nonce",
                      "try checkStreamTime()", "verified.matches(expected)"):
            self.assertIn(token, authorized)
        store = (ROOT / "Shared/SecretStore.swift").read_text()
        self.assertIn("session.verifyAuthorizedStream(expected: expected", store)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("verifyAuthorizedEnrollmentStream(", path.read_text())
