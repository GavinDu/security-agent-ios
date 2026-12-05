"""Mac WireGuard per-peer address proposal must not silently reuse a slot."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
POLICY = (ROOT / "Shared/MacPeerAddressAllocationPolicy.swift").read_text()
MAC = (ROOT / "macos/AgentMac/MacDashboard.swift").read_text()
WF = (ROOT / ".github/workflows/validate.yml").read_text()
SWIFT = (ROOT / "Tests/build/mac_peer_address_allocation_smoke.swift").read_text()
NATIVE = (ROOT / "Tests/iOS/MacPeerAddressAllocationPolicyTests.swift").read_text()


class MacPeerAllocationBoundaryTests(unittest.TestCase):
    def test_reject_duplicates_before_new_reservation(self):
        for token in [
            "IPhonePairingImportPolicy.validatedPublicKey(publicKey)",
            "IPhonePairingImportPolicy.validatedPublicKey(reservation.publicKey)",
            "existing.count < maxClients", "keys.insert(reservation.publicKey).inserted",
            "slots.insert(reservation.slot).inserted", "!keys.contains(publicKey)",
        ]:
            self.assertIn(token, POLICY)
        self.assertLess(POLICY.index("slots.insert(reservation.slot).inserted"),
                        POLICY.index("for number in Int(firstClient)"))

    def test_roster_transactions_are_isolated_and_not_live_provisioning(self):
        for token in ["actor MacPeerRosterCoordinator", "pending == nil",
                      "current == expected", "current.revision < UInt64.max",
                      "proposed.firstIndex(of: exactPeer)", "plan.id == id",
                      "canonical == plan.after", "canonical == plan.before.peers",
                      "revision: current.revision + 1"]:
            self.assertIn(token, POLICY)
        self.assertIn("testConcurrentEnrollmentAndReadback", NATIVE)
        self.assertIn("testExactRevokeAndRollbackInvalidateSnapshot", NATIVE)
        self.assertIn("testCorruptRosterOverflowAndDifferentEpoch", NATIVE)
        self.assertIn("Mac peer roster serialization and readback transaction policy passed", SWIFT)
        self.assertNotIn("MacPeerRosterCoordinator", MAC)
        self.assertIn("Single-device preview", MAC)

    def test_durable_roster_blocks_unfenced_recovery_and_stale_writes(self):
        for token in ["MacPeerRosterJournal", "persistenceBlocked = true",
                      "guard persist(next: current, pending: plan, ledger: ledger)",
                      "guard persist(next: next, pending: nil, ledger: ledger)",
                      "readback.serverPublicKey == journal.serverPublicKey",
                      "readback.peers == current.peers", "guard journal == nil else",
                      "flock(fd, LOCK_EX | LOCK_NB)", "guard try read() == expected",
                      "options: .withoutOverwriting", "options: .atomic",
                      "try sync(file)", "try sync(directory)", "O_NOFOLLOW",
                      "try encode(record) == bytes"]:
            self.assertIn(token, POLICY)
        self.assertIn("testPersistentMutationRequiresSameServerFencedInventoryOnEveryPrepareAndSettlement", NATIVE)
        self.assertIn("Persistent peer roster fresh same-server inventory gate passed", SWIFT)
        self.assertIn("testDurableRosterRestartAndFencedRecovery", NATIVE)
        self.assertIn("testDurableRosterRejectsMissingOrOversizedRecordAndUnsafeDirectory", NATIVE)
        self.assertIn("Durable peer roster journal restart and fenced readback passed", SWIFT)
        self.assertIn("owner == UInt32(geteuid())", POLICY)
        self.assertIn("info.st_nlink == 1", POLICY)
        self.assertIn("testDurableRosterWriteFailureBlocksAndDoesNotBootstrap", NATIVE)
        self.assertIn("testDurableRosterRejectsUnknownFieldsAndWrongLockMode", NATIVE)
        self.assertNotIn("MacPeerRosterJournal", MAC)

    def test_executor_isolated_and_requires_durable_prepare_and_terminal_readback(self):
        executor = POLICY.split("actor MacPeerMutationExecutor", 1)[1]
        self.assertIn("guard !busy else", executor)
        self.assertIn("MacPeerRosterCoordinator(journal: journal)", executor)
        self.assertLess(executor.index("coordinator.prepare("), executor.index("owner.apply("))
        self.assertLess(executor.index("owner.terminalInventory("), executor.index("coordinator.resolve("))
        self.assertIn("observation.lease == lease", executor)
        self.assertIn("observation.transactionID == transactionID", executor)
        self.assertIn("await owner.release(lease: lease)", executor)
        recovery = executor.split("case let .recover(transactionID):", 1)[1].split("private func valid", 1)[0]
        self.assertNotIn("owner.apply(", recovery)
        self.assertNotIn("bootstrap(", executor)
        self.assertNotIn("MacPeerMutationExecutor", MAC)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("MacPeerMutationExecutor", path.read_text())
        self.assertIn("Fenced peer executor durable dispatch and readback-only recovery passed", SWIFT)
        self.assertIn("testExecutorDoesNotInferRollbackFromApplyError", NATIVE)

    def test_receipt_is_public_candidate_only_and_not_profile_activation(self):
        receipt = POLICY.split("struct MacEnrollmentAddressReceipt", 1)[1]
        for token in ["settled.pending == nil", "settled.current.revision == expected.revision + 1",
                      "plan.before == expected", "settled.current.peers == plan.after",
                      "receipt.canonicalBytes() == bytes", "matchesUntrustedContext",
                      "MacPeerAddressAllocationPolicy.nextReservation"]:
            self.assertIn(token, receipt)
        self.assertIn("case let .enroll(requestID, expected, clientPublicKey) = lease.intent", POLICY)
        self.assertNotIn("MacEnrollmentAddressReceipt", MAC)
        owner_path = ROOT / "ios/AgentApp/VPN/EnrollmentNativeCallbackOwner.swift"
        public_owner_path = ROOT / "ios/AgentApp/VPN/EnrollmentPublicCallbackOwner.swift"
        coordinator_path = ROOT / "ios/AgentApp/VPN/EnrollmentPhaseCoordinator.swift"
        terminal_owner_path = ROOT / "ios/AgentApp/VPN/EnrollmentTerminalCallbackOwner.swift"
        for path in (ROOT / "ios").rglob("*.swift"):
            source = path.read_text()
            if path == owner_path:
                # Only the independently expected context TYPE is admitted.
                # Raw receipt parsing/verification is still outside this owner.
                self.assertEqual(source.count("MacEnrollmentAddressReceipt.Expected"), 1)
                self.assertIn("claim: VerifiedEnrollmentReceiptPolicy.Claim", source)
                self.assertIn("SharedKeychain.makeEnrollmentNativeWriteSession(claim:", source)
                source = source.replace("MacEnrollmentAddressReceipt.Expected", "")
                for token in ("VerifiedEnrollmentReceiptPolicy.verify(", "VerifiedEnrollmentReceiptPolicy.claim(",
                              "io.commitProfile(", "io.start(", "SharedProfileStore.save(", "startVPNTunnel("):
                    self.assertNotIn(token, source)
            elif path == public_owner_path:
                # Public continuation accepts only expected context, never a raw
                # receipt or standalone authorization. Native save is prohibited.
                self.assertEqual(source.count("MacEnrollmentAddressReceipt.Expected"), 1)
                self.assertIn("SharedKeychain.makeEnrollmentPublicCommitSession(expected:", source)
                source = source.replace("MacEnrollmentAddressReceipt.Expected", "")
                for token in ("VerifiedEnrollmentReceiptPolicy.verify(", "VerifiedEnrollmentReceiptPolicy.claim(",
                              "makeEnrollmentNativeWriteSession(", "io.save(", "io.commitProfile(", "io.start(",
                              "SharedProfileStore.save", "startVPNTunnel("):
                    self.assertNotIn(token, source)
            elif path == terminal_owner_path:
                # Read-only owner may name the independently supplied expected
                # context, but cannot parse receipts, acquire claims or write.
                self.assertEqual(source.count("MacEnrollmentAddressReceipt.Expected"), 1)
                self.assertIn("SharedKeychain.makeEnrollmentTerminalReadSession(expected:", source)
                self.assertIn("try session.inspect(", source)
                source = source.replace("MacEnrollmentAddressReceipt.Expected", "")
                for token in ("VerifiedEnrollmentReceiptPolicy.verify(", "VerifiedEnrollmentReceiptPolicy.claim(",
                              "makeEnrollmentNativeWriteSession(", "makeEnrollmentPublicCommitSession(",
                              "io.save(", "io.commitProfile(", "io.start(", "SharedProfileStore.save",
                              "startVPNTunnel(", "SecItemAdd(", "SecItemUpdate(", "SecItemDelete("):
                    self.assertNotIn(token, source)
            elif path == coordinator_path:
                self.assertEqual(source.count("MacEnrollmentAddressReceipt.Expected"), 1)
                self.assertIn("claim.matches(scope.expected)", source)
                self.assertIn("EnrollmentNativeCallbackOwner(", source)
                self.assertIn("EnrollmentPublicCallbackOwner(", source)
                source = source.replace("MacEnrollmentAddressReceipt.Expected", "")
                for token in ("VerifiedEnrollmentReceiptPolicy.verify(", "VerifiedEnrollmentReceiptPolicy.claim(",
                              "makeEnrollmentNativeWriteSession(", "makeEnrollmentPublicCommitSession(",
                              "io.save(", "io.commitProfile(", "io.start(", "SharedProfileStore.save", "startVPNTunnel("):
                    self.assertNotIn(token, source)
            else:
                self.assertNotIn("EnrollmentPhaseCoordinator(", source)
                self.assertNotIn("makeEnrollmentNativeWriteSession(", source)
                self.assertNotIn("makeEnrollmentPublicCommitSession(", source)
                self.assertNotIn("EnrollmentNativeCallbackOwner(", source)
                self.assertNotIn("EnrollmentPublicCallbackOwner(", source)
            if path != terminal_owner_path:
                self.assertNotIn("makeEnrollmentTerminalReadSession(", source)
                self.assertNotIn("EnrollmentTerminalCallbackOwner(", source)
            self.assertNotIn("MacEnrollmentAddressReceipt", source)
        self.assertIn("Committed enrollment public receipt and exact request context passed", SWIFT)
        self.assertIn("testEnrollmentRecoveryNeverIssuesReceiptWithoutOriginalRequestBinding", NATIVE)

    def test_enrollment_request_and_receipt_share_atomic_roster_journal(self):
        for token in ["enrollmentRequestID: enrollmentRequestID", "ledger: ledger",
                      "MacEnrollmentLedger.maxRequests", "Set(ledger.usedRequestIDs)",
                      "enrollmentLedger?.usedRequestIDs.contains(id)",
                      "reread == record", "observation.inventory.peers == record.current.peers"]:
            self.assertIn(token, POLICY)
        replay = POLICY.split("private func replayReceipt", 1)[1].split("private func valid", 1)[0]
        self.assertNotIn("owner.apply(", replay)
        self.assertNotIn("coordinator.prepare(", replay)
        self.assertIn("staleReplay", NATIVE)

    def test_no_unsafe_mac_provisioning_claim_and_required_swift_tests(self):
        self.assertIn("This UI does not run sudo", MAC)
        self.assertIn("Shared/MacPeerAddressAllocationPolicy.swift", WF)
        self.assertIn("Tests/build/mac_peer_address_allocation_smoke.swift", WF)
        self.assertIn("testTwoDifferentCanonicalPeersReceiveDistinctIPv4AndIPv6", NATIVE)
        self.assertIn("Fully reserved block", SWIFT)

if __name__ == "__main__":
    unittest.main()
