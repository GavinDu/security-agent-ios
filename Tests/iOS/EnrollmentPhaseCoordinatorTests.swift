import Foundation
import XCTest
@testable import AgentApp

final class EnrollmentPhaseCoordinatorTests: XCTestCase {
    private func scope(lease: UUID = UUID()) -> EnrollmentPhaseCoordinator.Scope {
        .init(expected: .init(requestID: UUID(), transactionID: UUID(),
            serverPublicKey: "server", clientPublicKey: "client",
            rosterEpoch: UUID(), revision: 1, slot: 2),
            generation: UUID(), leaseID: lease, dispatchID: UUID(),
            commitID: UUID(), baselineDigest: "baseline")
    }

    func testExactFenceAndDuplicateNativeCallbackPublishOnlyOnce() {
        let owner = EnrollmentPhaseCoordinator()
        let expected = scope()
        var nativeReply: EnrollmentPhaseCoordinator.Completion?
        var publicReply: EnrollmentPhaseCoordinator.Completion?
        var publications = 0
        let published = expectation(description: "public phase")
        let done = expectation(description: "terminal observation")
        owner.run(scope: expected, deadline: ContinuousClock().now.advanced(by: .seconds(10)),
            readFence: { expected }, native: { verify, reply in
                do { try verify() } catch { XCTFail("unexpected fence failure: \(error)"); reply(.failure(error)); return }
                nativeReply = reply
            }, publish: { verify, reply in
                do { try verify() } catch { XCTFail("unexpected fence failure: \(error)"); reply(.failure(error)); return }
                publications += 1
                publicReply = reply
                published.fulfill()
            }, completed: { result in
                if case .failure(let error) = result { XCTFail("unexpected terminal failure: \(error)") }
                done.fulfill()
            })
        nativeReply?(.success(()))
        nativeReply?(.success(()))
        wait(for: [published], timeout: 3)
        publicReply?(.success(()))
        wait(for: [done], timeout: 3)
        XCTAssertEqual(publications, 1)
    }

    func testLeaseChangeBetweenPhasesRejectsPublication() {
        let owner = EnrollmentPhaseCoordinator()
        let expected = scope()
        var current = expected
        var nativeReply: EnrollmentPhaseCoordinator.Completion?
        let done = expectation(description: "changed lease")
        owner.run(scope: expected, deadline: ContinuousClock().now.advanced(by: .seconds(10)),
            readFence: { current }, native: { _, reply in nativeReply = reply },
            publish: { _, _ in XCTFail("no publication") }, completed: { result in
                guard case .failure(let error) = result else { XCTFail("must fail"); done.fulfill(); return }
                XCTAssertEqual(error as? EnrollmentPhaseCoordinator.Failure, .ownerChanged)
                done.fulfill()
            })
        current = .init(expected: expected.expected, generation: expected.generation, leaseID: UUID(),
            dispatchID: expected.dispatchID, commitID: expected.commitID, baselineDigest: expected.baselineDigest)
        nativeReply?(.success(()))
        wait(for: [done], timeout: 3)
    }

    func testExpiryBetweenPhasesRejectsPublication() {
        var clock = ContinuousClock().now
        let owner = EnrollmentPhaseCoordinator(now: { clock })
        let expected = scope()
        var nativeReply: EnrollmentPhaseCoordinator.Completion?
        let done = expectation(description: "expired")
        owner.run(scope: expected, deadline: clock.advanced(by: .seconds(10)),
            readFence: { expected }, native: { _, reply in nativeReply = reply },
            publish: { _, _ in XCTFail("no publication") }, completed: { result in
                guard case .failure(let error) = result else { XCTFail("must fail"); done.fulfill(); return }
                XCTAssertEqual(error as? EnrollmentPhaseCoordinator.Failure, .expired)
                done.fulfill()
            })
        clock = clock.advanced(by: .seconds(11))
        nativeReply?(.success(()))
        wait(for: [done], timeout: 3)
    }

    func testCancelWhileNativePendingRejectsPublication() {
        let owner = EnrollmentPhaseCoordinator()
        let expected = scope()
        var nativeReply: EnrollmentPhaseCoordinator.Completion?
        let done = expectation(description: "cancelled")
        owner.run(scope: expected, deadline: ContinuousClock().now.advanced(by: .seconds(10)),
            readFence: { expected }, native: { _, reply in nativeReply = reply },
            publish: { _, _ in XCTFail("no publication") }, completed: { result in
                guard case .failure(let error) = result else { XCTFail("must fail"); done.fulfill(); return }
                XCTAssertEqual(error as? EnrollmentPhaseCoordinator.Failure, .cancelled)
                done.fulfill()
            })
        owner.cancel()
        nativeReply?(.success(()))
        wait(for: [done], timeout: 3)
    }

    func testPublicSuccessWithLostFenceIsNotSuccess() {
        let owner = EnrollmentPhaseCoordinator()
        let expected = scope()
        var current = expected
        var publicReply: EnrollmentPhaseCoordinator.Completion?
        let published = expectation(description: "public phase")
        let done = expectation(description: "lost fence")
        owner.run(scope: expected, deadline: ContinuousClock().now.advanced(by: .seconds(10)),
            readFence: { current }, native: { _, reply in reply(.success(())) },
            publish: { _, reply in publicReply = reply; published.fulfill() },
            completed: { result in
                guard case .failure(let error) = result else { XCTFail("must fail"); done.fulfill(); return }
                XCTAssertEqual(error as? EnrollmentPhaseCoordinator.Failure, .ownerChanged)
                done.fulfill()
            })
        wait(for: [published], timeout: 3)
        current = scope()
        publicReply?(.success(()))
        wait(for: [done], timeout: 3)
    }
}
