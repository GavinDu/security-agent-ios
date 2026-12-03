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
        XCTAssertEqual(events, ["lease", "inventory", "reserve-and-mark", "save"])
        save?(nil)
        wait(for: [reloading], timeout: 3)
        inventory?([candidate], nil)
        wait(for: [done], timeout: 3)
        XCTAssertEqual(events, ["lease", "inventory", "reserve-and-mark", "save", "inventory", "verified-native-only"])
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
                  finish: { _ in XCTFail("no finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
    }
}
