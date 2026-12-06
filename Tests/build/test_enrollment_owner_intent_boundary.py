from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]

class EnrollmentOwnerIntentBoundaryTests(unittest.TestCase):
    def test_real_keychain_wrapper_uses_device_only_insert_and_read_only_recovery(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        persist = source.split("static func persistEnrollmentOwnerIntent", 1)[1].split("static func recoverEnrollmentOwnerIntent", 1)[0]
        for token in ("acquireCredentialMutationLease()", "freshnessPin(server:", "readDeviceOnlyEnrollmentPin(account)",
                      "wireguard.enrollment.intent.v1.", "SecItemAdd(", "kSecAttrSynchronizable as String] = false",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"):
            self.assertIn(token, persist)
        recovery = source.split("static func recoverEnrollmentOwnerIntent", 1)[1].split("private static func enrollmentPinAccount", 1)[0]
        for token in ("acquireCredentialMutationLease()", "freshnessPin(server:", "readDeviceOnlyEnrollmentPin(account)"):
            self.assertIn(token, recovery)
        for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        for path in (ROOT / "ios").rglob("*.swift"):
            for token in ("persistEnrollmentOwnerIntent(", "recoverEnrollmentOwnerIntent("):
                self.assertNotIn(token, path.read_text())

    def test_integrated_claim_requires_durable_context_under_same_local_lease(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        entry = source.split("static func completeAuthorizedEnrollmentClaim", 1)[1].split("private static func claimVerifiedEnrollmentReceipt", 1)[0]
        self.assertLess(entry.index("persistEnrollmentOwnerIntent("), entry.index("beginEnrollmentFreshness("))
        self.assertLess(entry.index("beginEnrollmentFreshness("), entry.index("session.verifyAuthorizedAndClaim("))
        self.assertIn("claimVerifiedEnrollmentReceipt(verified, validateOwnerIntent:", entry)
        self.assertIn("EnrollmentOwnerIntentPolicy.recover(", entry)
        self.assertIn("stored.expected == expected, stored.daemonGeneration == daemonGeneration", entry)
        self.assertNotIn("acquireCredentialMutationLease()", entry)
        claim = source.split("private static func claimVerifiedEnrollmentReceipt", 1)[1].split("static func recoverEnrollmentClaimEvidence", 1)[0]
        self.assertNotIn("validateOwnerIntent: () throws -> Void =", claim)
        self.assertLess(claim.index("acquireCredentialMutationLease()"), claim.index("try validateOwnerIntent()"))
        self.assertLess(claim.index("try validateOwnerIntent()"), claim.index("SecItemAdd("))
        actor = (ROOT / "Shared/EnrollmentReceiptFreshnessPolicy.swift").read_text()
        method = actor.split("func verifyAuthorizedAndClaim(", 1)[1].split("private func checkStreamTime()", 1)[0]
        self.assertLess(method.index("try await verifyAuthorizedStream"), method.index("try checkStreamTime()"))
        self.assertLess(method.index("try checkStreamTime()"), method.index("try claim(verified)"))
        self.assertIn("try checkStreamTime()", method.split("try claim(verified)", 1)[1])
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("completeAuthorizedEnrollmentClaim(", path.read_text())

    def test_fresh_exchange_reservation_refuses_existing_claim_or_duplicate_intent(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        persist = source.split("static func persistEnrollmentOwnerIntent", 1)[1].split("static func recoverEnrollmentOwnerIntent", 1)[0]
        self.assertLess(persist.index("acquireCredentialMutationLease()"), persist.index("readDeviceOnlyEnrollmentPin(claimAccount)"))
        self.assertLess(persist.index("readDeviceOnlyEnrollmentPin(claimAccount)"), persist.index("EnrollmentOwnerIntentPolicy.persist("))
        self.assertIn("mode == .freshExchange && status == errSecDuplicateItem", persist)
        entry = source.split("static func completeAuthorizedEnrollmentClaim", 1)[1].split("private static func claimVerifiedEnrollmentReceipt", 1)[0]
        self.assertLess(entry.index("mode: .freshExchange"), entry.index("beginEnrollmentFreshness("))
        policy = (ROOT / "Shared/EnrollmentOwnerIntentPolicy.swift").read_text()
        self.assertIn("guard mode != .freshExchange else { throw Failure.alreadyReserved }", policy)

    def test_scoped_recovery_binds_both_records_under_one_lease(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        recovery = source.split("static func recoverEnrollmentClaimEvidence", 1)[1].split("static func acquireCredentialLifetimeLease", 1)[0]
        self.assertIn("scope: EnrollmentOwnerIntentPolicy.Scope", recovery)
        self.assertEqual(recovery.count("acquireCredentialMutationLease()"), 1)
        self.assertLess(recovery.index("acquireCredentialMutationLease()"), recovery.index("EnrollmentOwnerIntentPolicy.recoverClaim("))
        for token in ("freshnessPin(server:", "readDeviceOnlyEnrollmentPin(intentAccount)", "readDeviceOnlyEnrollmentPin(claimAccount)"):
            self.assertIn(token, recovery)
        for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "beginEnrollmentFreshness(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        policy = (ROOT / "Shared/EnrollmentOwnerIntentPolicy.swift").read_text()
        combined = policy.split("static func recoverClaim(", 1)[1].split("private struct Record", 1)[0]
        self.assertIn("expected: intent.expected", combined)
        self.assertLess(combined.index("let intent = try recover("), combined.index("let claimBytes = try readClaim()"))
        self.assertIn("_ = try stableIntent()", combined)
        self.assertIn("_ = try stableClaim()", combined)
        self.assertIn("_ = try stablePin()", combined)

    def test_actual_claim_boundary_requires_bounded_exclusive_connection(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        entry = source.split("static func completeAuthorizedEnrollmentClaim", 1)[1].split("private static func claimVerifiedEnrollmentReceipt", 1)[0]
        self.assertIn("connection: EnrollmentBoundedConnection", entry)
        self.assertIn("defer { connection.close() }", entry)
        self.assertIn("connection.send(bytes, deadline: deadline)", entry)
        self.assertIn("connection.read(maximum, deadline: deadline)", entry)
        transport = (ROOT / "Shared/EnrollmentBoundedConnection.swift").read_text()
        for token in ("NWConnection", "connection.cancel()", "ContinuousClock().sleep(until: deadline)",
                      "withTaskCancellationHandler", "withCheckedThrowingContinuation",
                      "beforeResume: { closer.close() }", "maximumLength: maximum"):
            self.assertIn(token, transport)
        self.assertNotIn("NWConnection(host:", transport)
        self.assertNotIn("SecItem", transport)

    def test_activation_reservation_blocks_ordinary_start_and_is_not_activation(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reserveEnrollmentActivationIntent", 1)[1].split("static func recoverEnrollmentActivationIntent", 1)[0]
        for token in ("acquireCredentialMutationLease()", "EnrollmentActivationIntentPolicy.reserve(", "SecItemAdd(",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable as String] = false"):
            self.assertIn(token, reserve)
        recovery = source.split("static func recoverEnrollmentActivationIntent", 1)[1].split("private static func historicalActivationEvidence", 1)[0]
        historical = source.split("private static func historicalActivationEvidence", 1)[1].split("static func reserveEnrollmentNativeActivationJournal", 1)[0]
        for body in (recovery, historical):
            for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save("):
                self.assertNotIn(token, body)
        self.assertIn("HistoricalReservation", recovery)
        self.assertNotIn("SecItemAdd(", recovery)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentActivationAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveEnrollmentActivationIntent(", path.read_text())
        policy = (ROOT / "Shared/EnrollmentActivationIntentPolicy.swift").read_text()
        for token in ("claim.matches(expected)", "EnrollmentOwnerIntentPolicy.recoverClaim(", "recovered.intent.daemonGeneration == generation",
                      "candidate.publicProfileDigest()", "try readReservation() == stored"):
            self.assertIn(token, policy)

    def test_native_activation_journal_is_observation_only_and_blocks_orphans(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reserveEnrollmentNativeActivationJournal", 1)[1].split("static func recoverEnrollmentNativeActivationJournal", 1)[0]
        self.assertIn("acquireCredentialMutationLease()", reserve)
        self.assertIn("SecItemAdd(", reserve)
        self.assertIn("kSecAttrSynchronizable as String] = false", reserve)
        recovery = source.split("static func recoverEnrollmentNativeActivationJournal", 1)[1].split("static func persistEnrollmentOwnerIntent", 1)[0]
        for token in ("SecItemAdd(", "SecItemDelete(", "SecItemUpdate(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentNativeJournalAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveEnrollmentNativeActivationJournal(", path.read_text())
        policy = (ROOT / "Shared/EnrollmentNativeActivationJournalPolicy.swift").read_text()
        for token in ("activationIntentDigest: reservation.recordDigest", ".nativeCandidateOnly", ".candidateBoth", ".inconsistent",
                      "try readJournal() == stored", "try readEvidence() == evidence"):
            self.assertIn(token, policy)

    def test_activation_baseline_custody_is_device_only_and_required_by_journal(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        capture = source.split("static func reserveEnrollmentActivationBaseline", 1)[1].split("private static func recoverActivationBaselineUnderLease", 1)[0]
        for token in ("acquireCredentialMutationLease()", "SecItemAdd(", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
                      "kSecAttrSynchronizable as String] = false", "rotationRecordExists(enrollmentNativeJournalAccount)"):
            self.assertIn(token, capture)
        recovery = source.split("private static func recoverActivationBaselineUnderLease", 1)[1].split("static func reserveEnrollmentActivationIntent", 1)[0]
        for token in ("SecItemAdd(", "SecItemDelete(", "SecItemUpdate(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        journal = source.split("static func reserveEnrollmentNativeActivationJournal", 1)[1].split("static func persistEnrollmentOwnerIntent", 1)[0]
        self.assertEqual(journal.count("recoverActivationBaselineUnderLease(expected:"), 2)
        self.assertNotIn("originalProfile: ServerProfile", journal)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentBaselineAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveEnrollmentActivationBaseline(", path.read_text())

    def test_native_dispatch_reservation_is_one_shot_and_not_os_submission(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reserveEnrollmentNativeDispatch", 1)[1].split("static func verifyHistoricalEnrollmentNativeDispatch", 1)[0]
        for token in ("acquireCredentialMutationLease()", "Task.checkCancellation()", "SecItemAdd(",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable as String] = false",
                      "recoverActivationBaselineUnderLease(expected:", "readDeviceOnlyEnrollmentPin(enrollmentNativeJournalAccount)"):
            self.assertIn(token, reserve)
        recovery = source.split("static func verifyHistoricalEnrollmentNativeDispatch", 1)[1].split("static func reserveEnrollmentActivationBaseline", 1)[0]
        for token in ("SecItemAdd(", "SecItemDelete(", "SecItemUpdate(", "SharedProfileStore.save("):
            self.assertNotIn(token, recovery)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentNativeDispatchAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveEnrollmentNativeDispatch(", path.read_text())
        policy = (ROOT / "Shared/EnrollmentNativeDispatchPolicy.swift").read_text()
        for token in ("claim.matches(expected)", "verifyRecord(journal, evidence: evidence)", "journalDigest: Data(SHA256.hash(data: exactJournal))",
                      "== .baselineBoth", "guard result == .inserted", "try readDispatch() == stored"):
            self.assertIn(token, policy)

    def test_native_callback_owner_retains_custody_before_inventory_and_never_publishes(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        factory = source.split("static func makeEnrollmentNativeWriteSession", 1)[1].split("static func reserveEnrollmentNativeDispatch(", 1)[0]
        for token in ("acquireCredentialMutationLease()", "reserveEnrollmentNativeDispatchUnderLease(", "custody.journal.begin()",
                      "custody.journal.finish(token)", "== .nativeCandidateOnly", "try verifyDispatch()"):
            self.assertIn(token, factory)
        self.assertLess(factory.index("reserveEnrollmentNativeDispatchUnderLease("), factory.index("custody.journal.begin()"))
        self.assertNotIn("SharedProfileStore.save(", factory)
        owner = (ROOT / "ios/AgentApp/VPN/EnrollmentNativeCallbackOwner.swift").read_text()
        self.assertLess(owner.index("session = try makeSession()"), owner.index("self.io.loadAll"))
        self.assertLess(owner.index("session.prepare("), owner.index("self.io.save("))
        self.assertEqual(owner.count("self.io.loadAll"), 2)
        for token in ("sequencer.isAwaitingNativeCompletion", "nativeSettledAfterTimeout:", "session.finish(native)",
                      "NativeVPNManagerInventory.select", "io.status(manager) == .disconnected"):
            self.assertIn(token, owner)
        for token in ("io.commitProfile(", "io.start(", "SharedProfileStore.save("):
            self.assertNotIn(token, owner)
        for path in (ROOT / "ios").rglob("*.swift"):
            if path.name not in ("EnrollmentNativeCallbackOwner.swift", "EnrollmentPhaseCoordinator.swift"):
                self.assertNotIn("EnrollmentNativeCallbackOwner(", path.read_text())

    def test_native_callback_owner_checks_monotonic_deadline_not_just_timer(self):
        owner = (ROOT / "ios/AgentApp/VPN/EnrollmentNativeCallbackOwner.swift").read_text()
        self.assertIn("deadline = now().advanced(by: .seconds(30))", owner)
        self.assertIn("now() < deadline", owner)
        before_save = owner.split("try session.verifyBeforeSubmit(", 1)[1].split("self.io.save(", 1)[0]
        self.assertIn("try self.requireWithinDeadline()", before_save)
        before_reload = owner.split("}, reloadNative:", 1)[1].split("self.io.loadAll", 1)[0]
        self.assertIn("try self.requireWithinDeadline()", before_reload)
        finish = owner.split("}, commitPublicProfile:", 1)[1].split("try session.finish(native)", 1)[0]
        self.assertIn("try self.requireWithinDeadline()", finish)
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        terminal = source.split("finish: { native in", 1)[1].split("custody.token = nil", 1)[0]
        self.assertRegex(terminal, r"try checkOwner\(\)\s+try custody\.journal\.finish\(token\)")

    def test_public_commit_reservation_is_device_only_and_never_publishes(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        reserve = source.split("static func reserveEnrollmentPublicCommit", 1)[1].split("private final class NativeEnrollmentWriteCustody", 1)[0]
        for token in ("acquireCredentialMutationLease()", "SharedPreferenceWriteJournal.current.state == .clear",
                      "EnrollmentPublicCommitReservationPolicy.reserve(", "SecItemAdd(",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable as String] = false"):
            self.assertIn(token, reserve)
        for token in ("SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save("):
            self.assertNotIn(token, reserve)
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentPublicCommitAccount)", gate)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("reserveEnrollmentPublicCommit(", path.read_text())
        policy = (ROOT / "Shared/EnrollmentNativeDispatchPolicy.swift").read_text().split("enum EnrollmentPublicCommitReservationPolicy", 1)[1]
        for token in ("verifyHistorical(expected: expected", "SHA256.hash(data: dispatch)", "== .nativeCandidateOnly",
                      "guard result == .inserted", "try readRecord() == bytes"):
            self.assertIn(token, policy)

    def test_public_commit_writer_requires_scoped_capability_and_retains_markers(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        writer = source.split("static func makeEnrollmentPublicCommitSession", 1)[1].split("static func reserveEnrollmentPublicCommit", 1)[0]
        for token in ("acquireCredentialMutationLease()", "withExtendedLifetime(activeHandles)", "handles = nil",
                      "ContinuousClock().now < deadline", "EnrollmentPublicCommitReservationPolicy.commit(",
                      "SharedProfileStore.saveEnrollmentCandidate(", "SecItemAdd("):
            self.assertIn(token, writer)
        self.assertLess(writer.index("acquireCredentialMutationLease()"), writer.index("return EnrollmentPublicCommitSession"))
        self.assertLess(writer.index("attempted = true"), writer.index("try EnrollmentPublicCommitReservationPolicy.commit("))
        self.assertIn("if !published { handles = nil }", writer)
        self.assertIn("EnrollmentPublicCommitReservationPolicy.candidateCommitBytes(", writer)
        self.assertIn("EnrollmentTerminalObservationPolicy.reserve(", writer)
        for token in ("SecItemDelete(", "SecItemUpdate(", "startVPNTunnel("):
            self.assertNotIn(token, writer)
        store = (ROOT / "Shared/AgentConfig.swift").read_text()
        ordinary = store.split("static func save(_ profile: ServerProfile)", 1)[1].split("static func saveEnrollmentCandidate", 1)[0]
        self.assertIn("validated.enrollmentAddress == nil, load()?.enrollmentAddress == nil", ordinary)
        actual = store.split("static func saveEnrollmentCandidate", 1)[1].split("enum SharedPreferenceWriteJournal", 1)[0]
        self.assertLess(actual.index("authorization.consume()"), actual.index("defaults.set("))
        self.assertRegex(actual, r"try verifyOwner\(\)\s+defaults\.set")
        self.assertIn("SharedProfileReadbackPolicy.accepts(", actual)
        self.assertIn("load() == validated", actual)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("saveEnrollmentCandidate(", path.read_text())
            if path.name != "EnrollmentPublicCallbackOwner.swift":
                self.assertNotIn("makeEnrollmentPublicCommitSession(", path.read_text())

    def test_public_commit_recovery_is_read_only_and_independently_scoped(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        recovery = source.split("static func recoverEnrollmentPublicCommit", 1)[1].split("static func reserveEnrollmentPublicCommit", 1)[0]
        for token in ("acquireCredentialMutationLease()", "SharedPreferenceWriteJournal.current.state == .clear",
                      "EnrollmentPublicCommitReservationPolicy.recover(", "recoverActivationBaselineUnderLease(",
                      "readDeviceOnlyEnrollmentPin(enrollmentPublicCommitAccount)", "Task.checkCancellation()"):
            self.assertIn(token, recovery)
        for token in ("SecItemAdd(", "SecItemUpdate(", "SecItemDelete(", "SharedProfileStore.save", "startVPNTunnel("):
            self.assertNotIn(token, recovery)
        policy = (ROOT / "Shared/EnrollmentNativeDispatchPolicy.swift").read_text().split("enum EnrollmentPublicCommitReservationPolicy", 1)[1]
        recovery = policy.split("static func recover(", 1)[1].split("final class WriteAuthorization", 1)[0]
        for token in ("verifyHistorical(expected: expected", "try readRecord() == exact",
                      "first == second", "first != .baselineBoth"):
            self.assertIn(token, recovery)
        for token in ("insertIfAbsent", "WriteAuthorization(", "reserveAndMaybeWrite"):
            self.assertNotIn(token, recovery)

    def test_public_callback_owner_uses_independent_native_inventory_and_no_activation(self):
        owner = (ROOT / "ios/AgentApp/VPN/EnrollmentPublicCallbackOwner.swift").read_text()
        self.assertLess(owner.index("session = try makeSession()"), owner.index("requestInventory("))
        self.assertIn("try session.commit", owner)
        self.assertIn("try session.finish", owner)
        self.assertIn("NativeVPNManagerInventory.select", owner)
        self.assertIn("io.status(manager) == .disconnected", owner)
        self.assertIn("now() < deadline", owner)
        for token in ("io.save(", "io.start(", "io.commitProfile(", "SecItemDelete(", "SharedProfileStore.save"):
            self.assertNotIn(token, owner)
        for path in (ROOT / "ios").rglob("*.swift"):
            if path.name not in ("EnrollmentPublicCallbackOwner.swift", "EnrollmentPhaseCoordinator.swift"):
                self.assertNotIn("EnrollmentPublicCallbackOwner(", path.read_text())

    def test_phase_coordinator_binds_lease_and_never_activates(self):
        source = (ROOT / "ios/AgentApp/VPN/EnrollmentPhaseCoordinator.swift").read_text()
        for token in ("claim.matches(scope.expected)", "try readFence() == scope",
                      "now() < deadline", "try verify()", "stage == .native",
                      "stage == .publicProfile", "cancelled = true"):
            self.assertIn(token, source)
        for token in ("SecItemDelete(", "SharedProfileStore.save", "io.start(", "startVPNTunnel("):
            self.assertNotIn(token, source)
        for path in (ROOT / "ios").rglob("*.swift"):
            if path.name != "EnrollmentPhaseCoordinator.swift":
                self.assertNotIn("EnrollmentPhaseCoordinator(", path.read_text())

    def test_fresh_preparation_under_native_custody_never_replays(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        helper = source.split("private static func prepareFreshEnrollmentUnderLease", 1)[1].split("static func makeEnrollmentPublicCommitSession", 1)[0]
        for token in ("claim.matches(expected)", "EnrollmentActivationIntentPolicy.reserve(",
                      "EnrollmentActivationBaselinePolicy.reserve(", "EnrollmentNativeActivationJournalPolicy.reserve(",
                      "EnrollmentNativeActivationJournalPolicy.recover(", "SecItemAdd(",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable as String] = false",
                      "SharedPreferenceWriteJournal.current.state == .clear", "native.providerBundleIdentifier"):
            self.assertIn(token, helper)
        for token in ("acquireCredentialMutationLease()", "SecItemDelete(", "SecItemUpdate(", "SharedProfileStore.save", "startVPNTunnel("):
            self.assertNotIn(token, helper)
        factory = source.split("static func makeEnrollmentNativeWriteSession", 1)[1].split("static func reserveEnrollmentNativeDispatch(", 1)[0]
        self.assertLess(factory.index("custody.attempted = true"), factory.index("try prepareFreshEnrollmentUnderLease("))
        self.assertLess(factory.index("try prepareFreshEnrollmentUnderLease("), factory.index("try reserveEnrollmentNativeDispatchUnderLease("))
        policy = (ROOT / "Shared/EnrollmentActivationBaselinePolicy.swift").read_text().split("enum EnrollmentFreshPreparationPolicy", 1)[1]
        self.assertLess(policy.index("guard try recordsAreAbsent()"), policy.index("try reserveIntent()"))
        self.assertLess(policy.index("try reserveIntent()"), policy.index("try reserveBaseline()"))
        self.assertLess(policy.index("try reserveBaseline()"), policy.index("try reserveJournal()"))
        self.assertLess(policy.index("try reserveJournal()"), policy.index("try verifyPrepared()"))

    def test_terminal_observation_is_insert_only_after_independent_native_reload(self):
        source = (ROOT / "Shared/SecretStore.swift").read_text()
        finish = source.split("}, finish: { readNative in", 1)[1].split("static func recoverEnrollmentPublicCommit", 1)[0]
        for token in ("handles = nil", "withExtendedLifetime(activeHandles)",
                      "EnrollmentTerminalObservationPolicy.reserve(", "EnrollmentPublicCommitReservationPolicy.candidateCommitBytes(",
                      "readDeviceOnlyEnrollmentPin(enrollmentTerminalObservationAccount)", "SecItemAdd(",
                      "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrSynchronizable as String] = false"):
            self.assertIn(token, finish)
        recovery = source.split("static func recoverEnrollmentTerminalObservation", 1)[1].split("static func reserveEnrollmentPublicCommit", 1)[0]
        for token in ("acquireCredentialMutationLease()", "EnrollmentTerminalObservationPolicy.recover(",
                      "EnrollmentPublicCommitReservationPolicy.candidateCommitBytes(", "SharedPreferenceWriteJournal.current.state == .clear"):
            self.assertIn(token, recovery)
        for body in (finish, recovery):
            for token in ("SecItemDelete(", "SecItemUpdate(", "SharedProfileStore.save", "startVPNTunnel("):
                self.assertNotIn(token, body)
        self.assertNotIn("SecItemAdd(", recovery)
        self.assertIn("EnrollmentTerminalObservationPolicy.VerifiedObservation", recovery)
        self.assertIn("EnrollmentTerminalObservationPolicy.inspectUnderCustody(", recovery)
        self.assertLess(recovery.index("acquireCredentialMutationLease()"),
                        recovery.index("inspectUnderCustody("))
        self.assertIn("withExtendedLifetime(lease)", recovery)
        self.assertLess(recovery.index("handles = nil"), recovery.index("inspectUnderCustody("))
        gate = source.split("static func requireCredentialStartupClear", 1)[1].split("private static func pskStageExists", 1)[0]
        self.assertIn("rotationRecordExists(enrollmentTerminalObservationAccount)", gate)
        policy = (ROOT / "Shared/EnrollmentNativeDispatchPolicy.swift").read_text()
        candidate = policy.split("static func candidateCommitBytes", 1)[1].split("enum EnrollmentTerminalObservationPolicy", 1)[0]
        self.assertIn("== .candidateBoth", candidate)
        self.assertIn("try readRecord() == exact", candidate)
        terminal = policy.split("enum EnrollmentTerminalObservationPolicy", 1)[1]
        self.assertIn("SHA256.hash(data: commit)", terminal)
        self.assertIn("guard result == .inserted", terminal)
        self.assertIn("try readCandidateCommit() == commit", terminal)
        self.assertIn("fileprivate init(dispatchID:", terminal)
        self.assertIn("SHA256.hash(data: exactRecord)", terminal)
        inspect = terminal.split("static func inspectUnderCustody", 1)[1]
        self.assertLess(inspect.index("let initial = try readObservation()"), inspect.index("try inspect(initial)"))
        self.assertLess(inspect.index("try inspect(initial)"), inspect.index("try readObservation() == initial"))
        owner = (ROOT / "ios/AgentApp/VPN/EnrollmentTerminalCallbackOwner.swift").read_text()
        self.assertLess(owner.index("session = try makeSession()"), owner.index("io.loadAll"))
        proof = owner.split("func runProof(", 1)[1].split("func run(expected:", 1)[0]
        for token in ("preparation.context", "preparation.commitment", "deadline: preparation.deadline",
                      "leaseID: preparation.leaseID", "try readFence() == scope",
                      "try preparation.prepare(", "SharedKeychain.readEnrollmentTerminalSigningPin(",
                      "try result.get()", "try preparation.takePrepared()", "preparation.invalidate()"):
            self.assertIn(token, proof)
        self.assertLess(proof.index("try result.get()"), proof.index("try preparation.takePrepared()"))
        transport = (ROOT / "Shared/EnrollmentBoundedConnection.swift").read_text()
        settlement = transport.split("func receiveVerifiedContinuationSettlement(", 1)[1].split("private func readContinuationExact(", 1)[0]
        for token in ("continuationGrantDigest == grant.transcriptDigest", "receiveContinuationSettlement(acknowledgment, deadline: grant.deadline)",
                      "exactAcknowledgment: acknowledgment", "verifySettlement(", 'Data("SACS".utf8)', "close()"):
            self.assertIn(token, settlement)
        self.assertNotIn("transmitContinuationAcknowledgment(", settlement)
        grant = (ROOT / "Shared/EnrollmentContinuationGrantPolicy.swift").read_text()
        self.assertIn("private var transferred: TerminalPreparation?", grant)
        transfer = grant.split("func transferTerminalPreparation(", 1)[1].split("func terminalAcknowledgment(", 1)[0]
        self.assertLess(transfer.index("terminalGrant = nil"), transfer.index("TerminalPreparation(context:"))
        for token in ("NativeVPNManagerInventory.select", "io.status(manager) == .disconnected",
                      "now() < deadline", "try session.inspect", "stage == .waiting", "session = nil"):
            self.assertIn(token, owner)
        for token in ("io.save(", "io.start(", "SecItemDelete(", "SharedProfileStore.save"):
            self.assertNotIn(token, owner)
        for path in (ROOT / "ios").rglob("*.swift"):
            self.assertNotIn("recoverEnrollmentTerminalObservation(", path.read_text())
            if path.name != "EnrollmentTerminalCallbackOwner.swift":
                self.assertNotIn("makeEnrollmentTerminalReadSession(", path.read_text())
