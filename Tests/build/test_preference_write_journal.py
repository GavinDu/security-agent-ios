"""Enforce journal before native write and no automatic relaunch recovery."""
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]
APP = (ROOT / "ios/AgentApp/VPN/TunnelManager.swift").read_text()
EXT = (ROOT / "ios/PacketTunnel/PacketTunnelProvider.swift").read_text()
class PreferenceJournalBoundaryTests(unittest.TestCase):
    def test_both_native_writes_arm_marker_before_mutating(self):
        save = APP.split("func save(_ candidate:", 1)[1].split("func connect()", 1)[0]
        legacy = APP.split("private func remediateLegacyFullTunnel()", 1)[1].split("func save(_ candidate:", 1)[0]
        self.assertLess(save.index("preferenceJournal.begin()"), save.index("nativeInventoryTrust.beginWrite()"))
        self.assertLess(legacy.index("preferenceJournal.begin()"), legacy.index("manager.isOnDemandEnabled = false"))
        self.assertIn("if !self.profileSave.isAwaitingNativeCompletion", save)
        self.assertIn("finishPreferenceJournal(journalToken)", save)
        self.assertLess(EXT.index("SharedPreferenceWriteJournal.current.state == .clear"), EXT.index("let transport = BoringTunTransport"))
        transport = (ROOT / "ios/PacketTunnel/BoringTunTransport.swift").read_text()
        resolved = transport.split("private func startResolved(", 1)[1].split("private func armStartupDeadline", 1)[0]
        self.assertLess(resolved.index("SharedPreferenceWriteJournal.current.state == .clear"), resolved.index("codec = try BoringTunCodec"))
        self.assertEqual(resolved.count("SharedPreferenceWriteJournal.current.state == .clear"), 2)
    def test_relaunch_only_clears_after_explicit_request_and_empty_inventory(self):
        recovery = APP.split("private func finishManualPreferenceRecovery", 1)[1].split("private func finishPreferenceJournal", 1)[0]
        self.assertIn("nativeInventoryTrust.permitsMutation && manager == nil", recovery)
        self.assertIn("ownerConfirmedRestartAndRemoval: true", recovery)
        self.assertNotIn("startVPNTunnel", recovery)
        self.assertNotIn("removeFromPreferences", recovery)
        self.assertIn("requestedManualRecovery = nil", APP)
        self.assertIn("if let manualRecovery", APP)
if __name__ == "__main__":
    unittest.main()


class CredentialPreferenceExclusionTests(unittest.TestCase):
    def test_all_native_writes_hold_preference_lease_and_normal_save_holds_lifetime(self):
        for name, end, lifetime in (
            ("private func remediateLegacyFullTunnel()", "func save(_ candidate:", "false"),
            ("func save(_ candidate:", "func connect()", "true"),
            ("private func disableVerifiedOnDemand()", "var canShowPrivateChat:", "false"),
        ):
            body = APP.split(name, 1)[1].split(end, 1)[0]
            self.assertLess(body.index("acquirePreferenceLease(requireLifetime: " + lifetime + ")"), body.index("preferenceJournal.begin()"))
            self.assertLess(body.index("preferenceLease = (journalToken, handles)"), body.index("nativeInventoryTrust.beginWrite()"))
        self.assertIn("defer { releasePreferenceLease(token) }", APP)
        self.assertIn("self?.releasePreferenceLease(journalToken)", APP)
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        mutation = source.split("private static func acquireCredentialMutationLease()", 1)[1].split("private static func rotationRecordExists", 1)[0]
        self.assertIn("CredentialLifetimeLease.acquireMutation", mutation)
        self.assertIn("guard journal.state == .clear", mutation)
        lock = (ROOT / "Shared/CredentialLifetimeLease.swift").read_text()
        order = lock.split("static func acquireMutation", 1)[1]
        self.assertLess(order.index("domain: .preferenceWrite"), order.index("let lifetime = try acquire"))
        self.assertLess(order.index("let lifetime = try acquire"), order.index("try verifyPreferenceClear()"))
