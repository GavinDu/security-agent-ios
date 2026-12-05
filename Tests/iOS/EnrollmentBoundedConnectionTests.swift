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

    private func continuationRequest() -> Data {
        Data("SAPC".utf8) + Data(repeating: 0, count: 157)
    }

    private final class ReadScript: @unchecked Sendable {
        private let lock = NSLock()
        private var chunks: [EnrollmentBoundedConnection.Chunk]
        init(_ chunks: [EnrollmentBoundedConnection.Chunk]) { self.chunks = chunks }
        func next(_ maximum: Int) -> EnrollmentBoundedConnection.Chunk {
            lock.lock(); defer { lock.unlock() }
            guard !chunks.isEmpty else {
                XCTFail("unexpected read")
                return .init(data: nil, eof: true)
            }
            let chunk = chunks.removeFirst()
            XCTAssertLessThanOrEqual(chunk.data?.count ?? 0, maximum)
            return chunk
        }
    }

    func testContinuationFragmentedGrantAndExactHalfClose() async throws {
        let script = ReadScript([
            .init(data: Data("SA".utf8), eof: false),
            .init(data: Data([0x43, 0x47, 0, 0, 0, 3]), eof: false),
            .init(data: Data([1]), eof: false),
            .init(data: Data([2, 3]), eof: false),
            .init(data: nil, eof: true)
        ])
        let closed = expectation(description: "closed once")
        closed.assertForOverFulfill = true
        let sent = expectation(description: "terminal frame half-closed")
        let connection = EnrollmentBoundedConnection(send: { bytes, done in
            XCTAssertEqual(bytes.prefix(4), Data("SAPC".utf8))
            done(.success(()))
        }, read: { maximum, done in done(.success(script.next(maximum))) },
            close: { closed.fulfill() }, finalSend: { bytes, done in
                XCTAssertEqual(bytes, Data("SACA".utf8) + Data([0, 0, 0, 2, 4, 5]))
                sent.fulfill()
                done(.success(()))
                done(.failure(CancellationError()))
            })
        let end = deadline()
        let grant = try await connection.receiveContinuationGrant(continuationRequest(), deadline: end)
        XCTAssertEqual(grant, Data([1, 2, 3]))
        try await connection.transmitContinuationAcknowledgment(Data([4, 5]), deadline: end)
        await fulfillment(of: [sent, closed], timeout: 2)
        do {
            try await connection.transmitContinuationAcknowledgment(Data([4, 5]), deadline: end)
            XCTFail("replayed terminal acknowledgment")
        } catch EnrollmentBoundedConnection.Failure.wrongPhase {}
    }

    func testContinuationMalformedHeaderOrPrematureEOFCloses() async throws {
        let invalid: [EnrollmentBoundedConnection.Chunk] = [
            .init(data: Data("SAPF".utf8) + Data([0, 0, 0, 1]), eof: false),
            .init(data: Data("SACG".utf8) + Data([0, 0, 32, 1]), eof: false),
            .init(data: Data("SACG".utf8) + Data([0, 0, 0, 0]), eof: false),
            .init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: true)
        ]
        for chunk in invalid {
            let closed = expectation(description: "bad grant closed")
            let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
                read: { _, done in done(.success(chunk)) }, close: { closed.fulfill() },
                finalSend: { _, _ in XCTFail("ack after invalid grant") })
            do {
                _ = try await connection.receiveContinuationGrant(continuationRequest(), deadline: deadline())
                XCTFail("invalid grant accepted")
            } catch {}
            await fulfillment(of: [closed], timeout: 2)
        }
    }

    func testContinuationTrailingServerDataIsNotCompletion() async throws {
        let script = ReadScript([
            .init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: false),
            .init(data: Data([1]), eof: false),
            .init(data: Data([9]), eof: true)
        ])
        let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
            read: { maximum, done in done(.success(script.next(maximum))) }, close: {},
            finalSend: { _, done in done(.success(())) })
        let end = deadline()
        _ = try await connection.receiveContinuationGrant(continuationRequest(), deadline: end)
        do {
            try await connection.transmitContinuationAcknowledgment(Data([1]), deadline: end)
            XCTFail("trailing data accepted")
        } catch EnrollmentBoundedConnection.Failure.invalidFrame {}
    }

    func testContinuationCannotExtendOriginalDeadlineOrUseLegacySend() async throws {
        let script = ReadScript([
            .init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: false),
            .init(data: Data([1]), eof: false)
        ])
        let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
            read: { maximum, done in done(.success(script.next(maximum))) }, close: {},
            finalSend: { _, _ in XCTFail("expired acknowledgment sent") })
        let end = ContinuousClock().now.advanced(by: .seconds(1))
        _ = try await connection.receiveContinuationGrant(continuationRequest(), deadline: end)
        try await ContinuousClock().sleep(until: end)
        do {
            try await connection.transmitContinuationAcknowledgment(Data([1]), deadline: deadline())
            XCTFail("deadline extended")
        } catch EnrollmentBoundedConnection.Failure.timedOut {}

        let legacy = EnrollmentBoundedConnection(send: { _, _ in XCTFail("SAPC sent over legacy API") },
            read: { _, _ in XCTFail("legacy read") }, close: {})
        do {
            try await legacy.send(continuationRequest(), deadline: deadline())
            XCTFail("legacy accepted SAPC")
        } catch EnrollmentBoundedConnection.Failure.wrongPhase {}
    }


    func testSettlementRequiresExactFrameAndEOFOnOriginalStream() async throws {
        for coalesced in [false, true] {
            var chunks: [EnrollmentBoundedConnection.Chunk] = [
                .init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: false),
                .init(data: Data([1]), eof: false),
                .init(data: Data("SA".utf8), eof: false),
                .init(data: Data("CS".utf8) + Data([0, 0, 0, 3]), eof: false),
                .init(data: Data([4]), eof: false),
                .init(data: Data([5, 6]), eof: coalesced)
            ]
            if !coalesced { chunks.append(.init(data: nil, eof: true)) }
            let script = ReadScript(chunks)
            let closed = expectation(description: "close settlement once")
            closed.assertForOverFulfill = true
            let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
                read: { maximum, done in done(.success(script.next(maximum))) },
                close: { closed.fulfill() }, finalSend: { bytes, done in
                    XCTAssertEqual(bytes, Data("SACA".utf8) + Data([0, 0, 0, 2, 2, 3]))
                    done(.success(()))
                    done(.failure(CancellationError()))
                })
            let end = deadline()
            _ = try await connection.receiveContinuationGrant(continuationRequest(), deadline: end)
            let result = try await connection.receiveContinuationSettlement(Data([2, 3]), deadline: end)
            XCTAssertEqual(result, Data([4, 5, 6]))
            await fulfillment(of: [closed], timeout: 2)
            do {
                _ = try await connection.receiveContinuationSettlement(Data([2, 3]), deadline: end)
                XCTFail("replayed settlement")
            } catch EnrollmentBoundedConnection.Failure.wrongPhase {}
        }
    }

    func testSettlementRejectsEOFOnlyTruncationWrongMagicAndTrailingData() async throws {
        typealias Chunk = EnrollmentBoundedConnection.Chunk
        let invalid: [[Chunk]] = [
            [.init(data: nil, eof: true)],
            [.init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: false)],
            [.init(data: Data("SACS".utf8) + Data([0, 0, 0, 0]), eof: false)],
            [.init(data: Data("SACS".utf8) + Data([0, 0, 32, 1]), eof: false)],
            [.init(data: Data("SACS".utf8) + Data([0, 0, 0, 2]), eof: false),
             .init(data: Data([4]), eof: true)],
            [.init(data: Data("SACS".utf8) + Data([0, 0, 0, 1]), eof: false),
             .init(data: Data([4]), eof: false), .init(data: Data([9]), eof: true)]
        ]
        for tail in invalid {
            let script = ReadScript([.init(data: Data("SACG".utf8) + Data([0, 0, 0, 1]), eof: false),
                .init(data: Data([1]), eof: false)] + tail)
            let closed = expectation(description: "bad settlement closed")
            let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
                read: { maximum, done in done(.success(script.next(maximum))) },
                close: { closed.fulfill() }, finalSend: { _, done in done(.success(())) })
            let end = deadline()
            _ = try await connection.receiveContinuationGrant(continuationRequest(), deadline: end)
            do {
                _ = try await connection.receiveContinuationSettlement(Data([2]), deadline: end)
                XCTFail("accepted invalid settlement")
            } catch {}
            await fulfillment(of: [closed], timeout: 2)
        }
    }

}
