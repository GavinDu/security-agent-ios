import Foundation
import NetworkExtension
import XCTest
@testable import AgentApp

final class EnrollmentTerminalCallbackOwnerTests: XCTestCase {
    private final class LeaseWitness {}
    private typealias Policy = EnrollmentTerminalObservationPolicy

    private func observation() throws -> Policy.VerifiedObservation {
        let dispatch = UUID(), commit = UUID(), bytes = Data([1, 2, 3])
        var record: Data?
        try Policy.reserve(dispatchID: dispatch, commitID: commit, verifyOwner: {},
            readCandidateCommit: { bytes }, readRecord: { record }, insertIfAbsent: { record = $0; return .inserted })
        return try Policy.recover(dispatchID: dispatch, commitID: commit, verifyOwner: {},
            readCandidateCommit: { bytes }, readRecord: { record })
    }

    private func manager() -> NETunnelProviderManager {
        let value = NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = AgentConstants.tunnelBundleID
        value.protocolConfiguration = config
        return value
    }

    func testFreshInventoryRetainsCustodyAndDuplicateRepliesAreIgnored() throws {
        var io = NativeVPNOperations()
        var reply: NativeVPNOperations.InventoryReply?
        weak var witness: LeaseWitness?
        var observations = 0
        let exact = try observation(), done = expectation(description: "read only")
        done.assertForOverFulfill = true
        io.readStatus = { _ in .disconnected }
        io.schedule = { _, _ in }
        io.loadAll = { callback in XCTAssertNotNil(witness); reply = callback }
        io.save = { _, _ in XCTFail("read only") }
        io.start = { _ in XCTFail("no activation") }
        let owner = EnrollmentTerminalCallbackOwner(io: io)
        owner.run(deadline: ContinuousClock().now.advanced(by: .seconds(5)), makeSession: {
            let lease = LeaseWitness(); witness = lease
            return .init(inspect: { read, inspect in
                defer { withExtendedLifetime(lease) {} }
                XCTAssertNotNil(try read())
                try inspect(exact)
                XCTAssertNotNil(try read())
            })
        }, inspect: { value in
            XCTAssertNotNil(witness)
            XCTAssertEqual(value, exact)
            observations += 1
        }, completed: { result in
            if case .failure(let error) = result { XCTFail("unexpected: \(error)") }
            XCTAssertNil(witness)
            done.fulfill()
        })
        XCTAssertNotNil(witness)
        let candidate = manager()
        reply?([candidate], nil)
        reply?([candidate], nil)
        wait(for: [done], timeout: 3)
        XCTAssertEqual(observations, 1)
    }

    func testLateInventoryAfterCancellationNeverInspects() {
        var io = NativeVPNOperations()
        var reply: NativeVPNOperations.InventoryReply?
        weak var witness: LeaseWitness?
        let done = expectation(description: "cancelled")
        io.schedule = { _, _ in }
        io.readStatus = { _ in .disconnected }
        io.loadAll = { reply = $0 }
        let owner = EnrollmentTerminalCallbackOwner(io: io)
        owner.run(deadline: ContinuousClock().now.advanced(by: .seconds(5)), makeSession: {
            let lease = LeaseWitness(); witness = lease
            return .init(inspect: { _, _ in withExtendedLifetime(lease) {}; XCTFail("late inspection") })
        }, inspect: { _ in XCTFail("late evidence") }, completed: { result in
            if case .failure(let error) = result { XCTAssertTrue(error is CancellationError) }
            else { XCTFail("cancelled") }
            XCTAssertNil(witness)
            done.fulfill()
        })
        owner.cancel()
        wait(for: [done], timeout: 3)
        reply?([manager()], nil)
        let drained = expectation(description: "drained")
        DispatchQueue.main.async { drained.fulfill() }
        wait(for: [drained], timeout: 3)
    }

    func testExpiredOrAmbiguousOrConnectedInventoryIsRejected() {
        for mode in 0..<3 {
            var io = NativeVPNOperations()
            var clock = ContinuousClock().now
            let candidate = manager(), done = expectation(description: "refused")
            io.schedule = { _, _ in }
            io.readStatus = { _ in mode == 2 ? .connected : .disconnected }
            io.loadAll = { reply in
                if mode == 0 { clock = clock.advanced(by: .seconds(6)) }
                reply(mode == 1 ? [candidate, candidate] : [candidate], nil)
            }
            let owner = EnrollmentTerminalCallbackOwner(io: io, now: { clock })
            owner.run(deadline: clock.advanced(by: .seconds(5)), makeSession: {
                .init(inspect: { _, _ in XCTFail("invalid inventory") })
            }, inspect: { _ in XCTFail("invalid evidence") }, completed: { result in
                if case .success = result { XCTFail("must refuse") }
                done.fulfill()
            })
            wait(for: [done], timeout: 3)
        }
    }

    func testCancellationDuringAcquisitionReleasesBeforeCompletion() {
        var io = NativeVPNOperations()
        weak var witness: LeaseWitness?
        let done = expectation(description: "cancelled during acquisition")
        io.loadAll = { _ in XCTFail("cancelled acquisition must not load") }
        let owner = EnrollmentTerminalCallbackOwner(io: io)
        owner.run(deadline: ContinuousClock().now.advanced(by: .seconds(5)), makeSession: {
            let lease = LeaseWitness(); witness = lease
            owner.cancel()
            return .init(inspect: { _, _ in withExtendedLifetime(lease) {}; XCTFail("cancelled") })
        }, inspect: { _ in XCTFail("cancelled") }, completed: { result in
            if case .failure(let error) = result { XCTAssertTrue(error is CancellationError) }
            else { XCTFail("cancelled") }
            XCTAssertNil(witness)
            done.fulfill()
        })
        wait(for: [done], timeout: 3)
    }

}
