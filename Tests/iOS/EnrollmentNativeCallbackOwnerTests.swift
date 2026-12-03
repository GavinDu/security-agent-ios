import Foundation
import NetworkExtension
import XCTest
@testable import AgentApp

final class EnrollmentNativeCallbackOwnerTests: XCTestCase {
    private func manager(version: Int = 2, digest: String = "baseline") -> NETunnelProviderManager {
        let manager = NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = AgentConstants.tunnelBundleID
        config.serverAddress = "home.example.org:51820"
        config.providerConfiguration = NativeProfileBindingPolicy.metadata(for: digest, version: version)
        manager.protocolConfiguration = config
        manager.isEnabled = true
        manager.isOnDemandEnabled = false
        manager.onDemandRules = []
        return manager
    }

    func testNativeOnlySaveRequiresFreshInventoryAndExactCandidateReadback() {
        var io = NativeVPNOperations()
        var events: [String] = []
        let baseline = manager()
        let candidate = manager(version: 4, digest: "candidate")
        var inventory: NativeVPNOperations.InventoryReply?
        var save: NativeVPNOperations.WriteReply?
        let saving = expectation(description: "native save")
        let reloading = expectation(description: "fresh readback")
        let done = expectation(description: "native observation")
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            inventory = reply
            events.append("inventory")
            if events.contains("save") { reloading.fulfill() }
        }
        io.save = { manager, reply in
            XCTAssertTrue(manager === baseline)
            let config = manager.protocolConfiguration as? NETunnelProviderProtocol
            XCTAssertEqual(config?.providerConfiguration?["publicProfileDigest"] as? String, "candidate")
            events.append("save")
            save = reply
            saving.fulfill()
        }
        io.commitProfile = { _ in XCTFail("no App Group publication") }
        io.start = { _ in XCTFail("no tunnel start") }
        let owner = EnrollmentNativeCallbackOwner(io: io)
        owner.run(makeSession: {
            events.append("lease")
            return .init(prepare: { native in
                XCTAssertEqual(native.metadata?["profileVersion"] as? Int, 2)
                events.append("reserve-and-mark")
                return "candidate"
            }, verifyBeforeSubmit: { native in
                XCTAssertEqual(native.metadata?["profileVersion"] as? Int, 2)
                events.append("verify-before-submit")
            }, finish: { native in
                XCTAssertEqual(native.metadata?["profileVersion"] as? Int, 4)
                events.append("verified-native-only")
            })
        }, completed: { result in
            if case .failure(let error) = result { XCTFail("unexpected failure: \(error)") }
            done.fulfill()
        })
        XCTAssertEqual(events, ["lease", "inventory"])
        let initial = inventory
        initial?([baseline], nil)
        initial?([baseline], nil)
        wait(for: [saving], timeout: 3)
        XCTAssertEqual(events, ["lease", "inventory", "reserve-and-mark", "verify-before-submit", "save"])
        save?(nil)
        wait(for: [reloading], timeout: 3)
        inventory?([candidate], nil)
        wait(for: [done], timeout: 3)
        XCTAssertEqual(events, ["lease", "inventory", "reserve-and-mark", "verify-before-submit", "save", "inventory", "verified-native-only"])
    }

    func testTimeoutBeforeInventoryCannotSubmitAndLateCallbackOnlySettles() {
        var io = NativeVPNOperations()
        var inventory: NativeVPNOperations.InventoryReply?
        var expire: (() -> Void)?
        io.loadAll = { inventory = $0 }
        io.readStatus = { _ in .disconnected }
        io.save = { _, _ in XCTFail("late inventory must not submit") }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, handler in expire = handler; return {} })
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer)
        var completions = 0
        owner.run(makeSession: {
            .init(prepare: { _ in XCTFail("no reservation after timeout"); return "candidate" },
                  verifyBeforeSubmit: { _ in XCTFail("no submission") },
                  finish: { _ in XCTFail("no finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            completions += 1
        })
        expire?()
        XCTAssertTrue(sequencer.isAwaitingNativeCompletion)
        XCTAssertEqual(completions, 1)
        inventory?([manager()], nil)
        let drained = expectation(description: "callback drain")
        DispatchQueue.main.async { DispatchQueue.main.async { drained.fulfill() } }
        wait(for: [drained], timeout: 3)
        XCTAssertFalse(sequencer.isBusy)
        XCTAssertEqual(completions, 1)
    }

    func testDuplicateInventoryRejectedBeforeReservation() {
        var io = NativeVPNOperations()
        let baseline = manager()
        io.loadAll = { $0([baseline, baseline], nil) }
        io.readStatus = { _ in .disconnected }
        io.save = { _, _ in XCTFail("duplicate inventory must not save") }
        let owner = EnrollmentNativeCallbackOwner(io: io)
        let done = expectation(description: "duplicate rejected")
        owner.run(makeSession: {
            .init(prepare: { _ in XCTFail("duplicate must not reserve"); return "candidate" },
                  verifyBeforeSubmit: { _ in XCTFail("no submission") },
                  finish: { _ in XCTFail("no finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
    }

    private final class LeaseWitness {}

    func testTimedOutSaveRetainsSessionUntilLateCallbackAndNeverReloads() {
        var io = NativeVPNOperations()
        let baseline = manager()
        var save: NativeVPNOperations.WriteReply?
        var expire: (() -> Void)?
        var loads = 0
        let saving = expectation(description: "save submitted")
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            loads += 1
            XCTAssertEqual(loads, 1)
            reply([baseline], nil)
        }
        io.save = { _, reply in save = reply; saving.fulfill() }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, handler in expire = handler; return {} })
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer)
        weak var witness: LeaseWitness?
        var completions = 0
        owner.run(makeSession: {
            let retained = LeaseWitness()
            witness = retained
            return .init(prepare: { _ in withExtendedLifetime(retained) { "candidate" } },
                verifyBeforeSubmit: { _ in withExtendedLifetime(retained) {} },
                finish: { _ in withExtendedLifetime(retained) {}; XCTFail("timeout cannot finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must time out") }
            completions += 1
        })
        wait(for: [saving], timeout: 3)
        expire?()
        XCTAssertNotNil(witness)
        XCTAssertTrue(sequencer.isAwaitingNativeCompletion)
        XCTAssertEqual(completions, 1)
        save?(nil)
        let drained = expectation(description: "late save drained")
        DispatchQueue.main.async { drained.fulfill() }
        wait(for: [drained], timeout: 3)
        XCTAssertNil(witness)
        XCTAssertFalse(sequencer.isBusy)
        XCTAssertEqual(loads, 1)
        XCTAssertEqual(completions, 1)
    }

    func testWrongCandidateReadbackNeverFinishes() {
        var io = NativeVPNOperations()
        let baseline = manager()
        let wrong = manager(version: 4, digest: "substituted")
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            loads += 1
            reply([loads == 1 ? baseline : wrong], nil)
        }
        io.save = { _, reply in reply(nil) }
        let owner = EnrollmentNativeCallbackOwner(io: io)
        let done = expectation(description: "wrong readback rejected")
        owner.run(makeSession: {
            .init(prepare: { _ in "candidate" }, verifyBeforeSubmit: { _ in },
                  finish: { _ in XCTFail("mismatch cannot finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertEqual(loads, 2)
    }

    func testAuthorizationLossBeforeSubmissionCannotSaveOrFinish() {
        var io = NativeVPNOperations()
        let baseline = manager()
        io.readStatus = { _ in .disconnected }
        io.loadAll = { $0([baseline], nil) }
        io.save = { _, _ in XCTFail("must not submit after owner loss") }
        let owner = EnrollmentNativeCallbackOwner(io: io)
        let done = expectation(description: "pre-submit denial")
        enum Denial: Error { case ownerLost }
        var reserved = false
        owner.run(makeSession: {
            .init(prepare: { _ in reserved = true; return "candidate" },
                  verifyBeforeSubmit: { _ in throw Denial.ownerLost },
                  finish: { _ in XCTFail("denied operation cannot finish") })
        }, completed: { result in
            if case .failure(let error) = result {
                XCTAssertTrue(error is Denial)
            } else { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertTrue(reserved)
        let configuration = baseline.protocolConfiguration as? NETunnelProviderProtocol
        XCTAssertEqual(configuration?.providerConfiguration?["profileVersion"] as? Int, 2)
    }

    func testTimeoutDuringFreshReadbackRetainsCustodyAndNeverFinishes() {
        var io = NativeVPNOperations()
        let baseline = manager()
        let candidate = manager(version: 4, digest: "candidate")
        var inventory: NativeVPNOperations.InventoryReply?
        var expire: (() -> Void)?
        let reading = expectation(description: "candidate readback requested")
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            loads += 1
            if loads == 1 { reply([baseline], nil) }
            else { inventory = reply; reading.fulfill() }
        }
        io.save = { _, reply in reply(nil) }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, handler in expire = handler; return {} })
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer)
        weak var witness: LeaseWitness?
        var completions = 0
        owner.run(makeSession: {
            let retained = LeaseWitness()
            witness = retained
            return .init(prepare: { _ in withExtendedLifetime(retained) { "candidate" } },
                verifyBeforeSubmit: { _ in withExtendedLifetime(retained) {} },
                finish: { _ in withExtendedLifetime(retained) {}; XCTFail("late readback cannot finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must time out") }
            completions += 1
        })
        wait(for: [reading], timeout: 3)
        expire?()
        XCTAssertNotNil(witness)
        XCTAssertTrue(sequencer.isAwaitingNativeCompletion)
        XCTAssertEqual(completions, 1)
        inventory?([candidate], nil)
        let drained = expectation(description: "late inventory drained")
        DispatchQueue.main.async { DispatchQueue.main.async { drained.fulfill() } }
        wait(for: [drained], timeout: 3)
        XCTAssertNil(witness)
        XCTAssertFalse(sequencer.isBusy)
        XCTAssertEqual(loads, 2)
        XCTAssertEqual(completions, 1)
    }

    func testMonotonicExpiryDuringPreparationPreventsSubmissionEvenBeforeTimerRuns() {
        var io = NativeVPNOperations()
        let baseline = manager()
        io.readStatus = { _ in .disconnected }
        io.loadAll = { $0([baseline], nil) }
        io.save = { _, _ in XCTFail("expired operation must not submit") }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, _ in return {} })
        var clock = ContinuousClock().now
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer, now: { clock })
        let done = expectation(description: "monotonic expiry")
        owner.run(makeSession: {
            .init(prepare: { _ in "candidate" },
                  verifyBeforeSubmit: { _ in clock = clock.advanced(by: .seconds(31)) },
                  finish: { _ in XCTFail("expired operation must not finish") })
        }, completed: { result in
            if case .failure(let error) = result,
               let transaction = error as? ProfileSaveSequencer.TransactionError,
               case .timedOut = transaction {} else { XCTFail("expected deadline failure") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        let configuration = baseline.protocolConfiguration as? NETunnelProviderProtocol
        XCTAssertEqual(configuration?.providerConfiguration?["profileVersion"] as? Int, 2)
    }

    func testMonotonicExpiryBeforeReadbackBlocksNewInventoryEvenBeforeTimerRuns() {
        var io = NativeVPNOperations()
        let baseline = manager()
        var clock = ContinuousClock().now
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            loads += 1
            XCTAssertEqual(loads, 1)
            reply([baseline], nil)
        }
        io.save = { _, reply in
            clock = clock.advanced(by: .seconds(31))
            reply(nil)
        }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, _ in return {} })
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer, now: { clock })
        let done = expectation(description: "expired after native save")
        owner.run(makeSession: {
            .init(prepare: { _ in "candidate" }, verifyBeforeSubmit: { _ in },
                  finish: { _ in XCTFail("expired readback must not finish") })
        }, completed: { result in
            if case .failure(let error) = result,
               let transaction = error as? ProfileSaveSequencer.TransactionError,
               case .timedOut = transaction {} else { XCTFail("expected deadline failure") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertEqual(loads, 1)
    }
    func testMonotonicExpiryWhileReadbackQueuedPreventsTerminalFinish() {
        var io = NativeVPNOperations()
        let baseline = manager()
        let candidate = manager(version: 4, digest: "candidate")
        var clock = ContinuousClock().now
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply in
            loads += 1
            if loads == 1 { reply([baseline], nil) }
            else {
                reply([candidate], nil)
                // The owner marshals the reply asynchronously to main.
                clock = clock.advanced(by: .seconds(31))
            }
        }
        io.save = { _, reply in reply(nil) }
        let sequencer = ProfileSaveSequencer(scheduleDeadline: { _, _ in return {} })
        let owner = EnrollmentNativeCallbackOwner(io: io, sequencer: sequencer, now: { clock })
        let done = expectation(description: "expired queued readback")
        owner.run(makeSession: {
            .init(prepare: { _ in "candidate" }, verifyBeforeSubmit: { _ in },
                  finish: { _ in XCTFail("expired readback must not retire marker") })
        }, completed: { result in
            if case .failure(let error) = result,
               let transaction = error as? ProfileSaveSequencer.TransactionError,
               case .timedOut = transaction {} else { XCTFail("expected deadline failure") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertEqual(loads, 2)
    }
}
