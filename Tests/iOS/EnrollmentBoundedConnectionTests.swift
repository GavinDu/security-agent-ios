import Foundation
import XCTest
@testable import AgentApp

final class EnrollmentBoundedConnectionTests: XCTestCase {
    private func deadline() -> ContinuousClock.Instant {
        ContinuousClock().now.advanced(by: .seconds(5))
    }

    func testExactEOFWithFinalDataAndDuplicateCallbacks() async throws {
        let connection = EnrollmentBoundedConnection(send: { bytes, done in
            XCTAssertEqual(bytes.count, 161)
            done(.success(()))
            done(.failure(CancellationError()))
        }, read: { maximum, done in
            XCTAssertEqual(maximum, 4)
            done(.success(.init(data: Data([1, 2, 3, 4]), eof: true)))
        }, close: {})
        let end = deadline()
        try await connection.send(Data(repeating: 0, count: 161), deadline: end)
        let bytes = try await connection.read(4, deadline: end)
        XCTAssertEqual(bytes, Data([1, 2, 3, 4]))
        let eof = try await connection.read(1, deadline: end)
        XCTAssertNil(eof)
        do { try await connection.send(Data(repeating: 0, count: 161), deadline: end); XCTFail("resend") }
        catch EnrollmentBoundedConnection.Failure.wrongPhase {}
    }

    func testExpiredOrStalledSendClosesAndRejectsRetry() async throws {
        let closed = expectation(description: "channel closed")
        let connection = EnrollmentBoundedConnection(send: { _, _ in
            // Deliberately never invoke completion.
        }, read: { _, _ in XCTFail("read after timeout") }, close: { closed.fulfill() })
        do {
            try await connection.send(Data(repeating: 0, count: 161),
                deadline: ContinuousClock().now.advanced(by: .milliseconds(100)))
            XCTFail("stalled send succeeded")
        } catch EnrollmentBoundedConnection.Failure.timedOut {}
        await fulfillment(of: [closed], timeout: 2)
        do { try await connection.send(Data(repeating: 0, count: 161), deadline: deadline()); XCTFail("retry") }
        catch EnrollmentBoundedConnection.Failure.wrongPhase {}
    }

    func testCancellationWhileReadSuspendedClosesWithoutCallback() async throws {
        let started = expectation(description: "read started")
        let closed = expectation(description: "channel closed")
        let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
            read: { _, _ in started.fulfill() }, close: { closed.fulfill() })
        let end = deadline()
        try await connection.send(Data(repeating: 0, count: 161), deadline: end)
        let task = Task { try await connection.read(4, deadline: end) }
        await fulfillment(of: [started], timeout: 2)
        task.cancel()
        do { _ = try await task.value; XCTFail("cancelled read succeeded") }
        catch is CancellationError {}
        await fulfillment(of: [closed], timeout: 2)
    }

    func testExplicitCloseWhileReadSuspendedWakesWaiter() async throws {
        let started = expectation(description: "read started")
        let closed = expectation(description: "closed exactly once")
        closed.assertForOverFulfill = true
        let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
            read: { _, _ in started.fulfill() }, close: { closed.fulfill() })
        let end = deadline()
        try await connection.send(Data(repeating: 0, count: 161), deadline: end)
        let task = Task { try await connection.read(4, deadline: end) }
        await fulfillment(of: [started], timeout: 2)
        connection.close()
        connection.close()
        do { _ = try await task.value; XCTFail("closed read succeeded") }
        catch EnrollmentBoundedConnection.Failure.closed {}
        await fulfillment(of: [closed], timeout: 2)
    }

    func testEmptyNonEOFAndOverReturningReadAreTerminal() async throws {
        for data in [Data(), Data(repeating: 0, count: 5)] {
            let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
                read: { _, done in done(.success(.init(data: data, eof: false))) }, close: {})
            let end = deadline()
            try await connection.send(Data(repeating: 0, count: 161), deadline: end)
            do { _ = try await connection.read(4, deadline: end); XCTFail("invalid read") }
            catch EnrollmentBoundedConnection.Failure.invalidChunk {}
        }
    }
}
