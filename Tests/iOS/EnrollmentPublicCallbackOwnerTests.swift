import Foundation
import NetworkExtension
import XCTest
@testable import AgentApp

final class EnrollmentPublicCallbackOwnerTests: XCTestCase {
    private final class LeaseWitness {}
    private func manager(_ digest: String) -> NETunnelProviderManager {
        let manager = NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = AgentConstants.tunnelBundleID
        config.serverAddress = "home.example.org:51820"
        config.providerConfiguration = NativeProfileBindingPolicy.metadata(for: digest, version: 4)
        manager.protocolConfiguration = config
        manager.isEnabled = true
        return manager
    }

    func testPublicationRetainsCustodyAcrossIndependentInventoryAndRejectsDuplicateCallbacks() {
        var io = NativeVPNOperations()
        var inventory: NativeVPNOperations.InventoryReply?
        var events: [String] = []
        let second = expectation(description: "independent reload")
        let done = expectation(description: "observed")
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, _ in }
        io.loadAll = { reply in
            inventory = reply
            events.append("load")
            if events.contains("publish") { second.fulfill() }
        }
        io.save = { _, _ in XCTFail("no native write") }
        io.start = { _ in XCTFail("no activation") }
        let owner = EnrollmentPublicCallbackOwner(io: io)
        weak var witness: LeaseWitness?
        owner.run(makeSession: {
            let lease = LeaseWitness()
            witness = lease
            events.append("lease")
            return .init(commit: { read in
                withExtendedLifetime(lease) {}
                XCTAssertEqual(try read()?.metadata?["publicProfileDigest"] as? String, "first")
                events.append("publish")
            }, finish: { read in
                withExtendedLifetime(lease) {}
                XCTAssertEqual(try read()?.metadata?["publicProfileDigest"] as? String, "second")
                events.append("observe")
            })
        }, completed: { result in
            if case .failure(let error) = result { XCTFail("unexpected: \(error)") }
            done.fulfill()
        })
        XCTAssertEqual(events, ["lease", "load"])
        let firstReply = inventory
        let first = manager("first")
        firstReply?([first], nil)
        firstReply?([first], nil)
        wait(for: [second], timeout: 3)
        XCTAssertNotNil(witness)
        inventory?([manager("second")], nil)
        wait(for: [done], timeout: 3)
        XCTAssertEqual(events, ["lease", "load", "publish", "load", "observe"])
        XCTAssertNil(witness)
    }

    func testTimeoutAfterPublicationIgnoresLateReadAndReleasesCustody() {
        var io = NativeVPNOperations()
        var inventory: NativeVPNOperations.InventoryReply?
        var expire: (() -> Void)?
        let second = expectation(description: "reload requested")
        let done = expectation(description: "timed out")
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, action in expire = action }
        io.loadAll = { reply in
            loads += 1
            if loads == 1 { reply([self.manager("first")], nil) }
            else { inventory = reply; second.fulfill() }
        }
        let owner = EnrollmentPublicCallbackOwner(io: io)
        weak var witness: LeaseWitness?
        var completions = 0
        owner.run(makeSession: {
            let lease = LeaseWitness()
            witness = lease
            return .init(commit: { _ in withExtendedLifetime(lease) {} },
                         finish: { _ in withExtendedLifetime(lease) {}; XCTFail("no late finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            completions += 1
            done.fulfill()
        })
        wait(for: [second], timeout: 3)
        XCTAssertNotNil(witness)
        expire?()
        wait(for: [done], timeout: 3)
        XCTAssertNil(witness)
        inventory?([manager("late")], nil)
        let drained = expectation(description: "late callback ignored")
        DispatchQueue.main.async { drained.fulfill() }
        wait(for: [drained], timeout: 3)
        XCTAssertEqual(completions, 1)
    }

    func testDuplicateInventoryBeforePublicationCannotWrite() {
        var io = NativeVPNOperations()
        let candidate = manager("candidate")
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, _ in }
        io.loadAll = { $0([candidate, candidate], nil) }
        let owner = EnrollmentPublicCallbackOwner(io: io)
        let done = expectation(description: "duplicate rejected")
        owner.run(makeSession: {
            .init(commit: { _ in XCTFail("no publication") }, finish: { _ in XCTFail("no finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
    }

    func testMonotonicExpiryAfterPublicationPreventsNewRead() {
        var io = NativeVPNOperations()
        var clock = ContinuousClock().now
        var loads = 0
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, _ in }
        io.loadAll = { reply in
            loads += 1
            reply([self.manager("first")], nil)
        }
        let owner = EnrollmentPublicCallbackOwner(io: io, now: { clock })
        let done = expectation(description: "expired")
        owner.run(makeSession: {
            .init(commit: { _ in clock = clock.advanced(by: .seconds(31)) },
                  finish: { _ in XCTFail("must not finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertEqual(loads, 1)
    }

    func testPostPublicationInventoryFailureDoesNotReportSuccessOrRetry() {
        var io = NativeVPNOperations()
        var loads = 0
        var publications = 0
        enum Fault: Error { case unavailable }
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, _ in }
        io.loadAll = { reply in
            loads += 1
            if loads == 1 { reply([self.manager("first")], nil) }
            else { reply(nil, Fault.unavailable) }
        }
        let owner = EnrollmentPublicCallbackOwner(io: io)
        let done = expectation(description: "readback failed")
        owner.run(makeSession: {
            .init(commit: { _ in publications += 1 },
                  finish: { _ in XCTFail("no terminal observation") })
        }, completed: { result in
            if case .failure(let error) = result { XCTAssertTrue(error is Fault) }
            else { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
        XCTAssertEqual(publications, 1)
        XCTAssertEqual(loads, 2)
        owner.run(makeSession: {
            XCTFail("one-shot owner cannot replay")
            return .init(commit: { _ in }, finish: { _ in })
        }, completed: { result in
            if case .success = result { XCTFail("must reject reuse") }
        })
        XCTAssertEqual(publications, 1)
    }

    func testConnectedInventoryCannotPublish() {
        var io = NativeVPNOperations()
        io.readStatus = { _ in .connected }
        io.schedule = { _, _ in }
        io.loadAll = { $0([self.manager("candidate")], nil) }
        let owner = EnrollmentPublicCallbackOwner(io: io)
        let done = expectation(description: "connected refused")
        owner.run(makeSession: {
            .init(commit: { _ in XCTFail("no publication while connected") },
                  finish: { _ in XCTFail("no finish") })
        }, completed: { result in
            if case .success = result { XCTFail("must fail") }
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
    }
}
