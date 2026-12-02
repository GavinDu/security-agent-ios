import Foundation
import Network

/// Owns exactly one already-authenticated, started stream. This adapter
/// does not authenticate a connection, choose an endpoint, or grant access.
/// Its trusted caller must transfer exclusive ownership of the ready stream.
actor EnrollmentBoundedConnection {
    enum Failure: Error, Equatable { case closed, wrongPhase, timedOut, invalidChunk }
    struct Chunk: Sendable {
        let data: Data?
        let eof: Bool
    }
    private enum Phase { case initial, sending, reading, receiving, terminal }
    private var phase = Phase.initial
    private var eof = false
    private let sendCallback: @Sendable (Data, @escaping @Sendable (Result<Void, Error>) -> Void) -> Void
    private let readCallback: @Sendable (Int, @escaping @Sendable (Result<Chunk, Error>) -> Void) -> Void
    private nonisolated let closer: EnrollmentConnectionCloser

    /// The supplied connection must already have passed independent channel
    /// authentication; .ready or a successful TCP connection alone is not trust.
    init(authenticatedReadyConnection connection: NWConnection) {
        self.sendCallback = { bytes, done in
            connection.send(content: bytes, completion: .contentProcessed { error in
                if let error { done(.failure(error)) } else { done(.success(())) }
            })
        }
        self.readCallback = { maximum, done in
            connection.receive(minimumIncompleteLength: 1, maximumLength: maximum) { bytes, _, complete, error in
                if let error { done(.failure(error)) }
                else { done(.success(Chunk(data: bytes, eof: complete))) }
            }
        }
        self.closer = EnrollmentConnectionCloser { connection.cancel() }
    }

    /// Deterministic callback seam. Start callbacks must be nonblocking and
    /// must not initiate new I/O after close; close must cancel underlying I/O.
    init(send: @escaping @Sendable (Data, @escaping @Sendable (Result<Void, Error>) -> Void) -> Void,
         read: @escaping @Sendable (Int, @escaping @Sendable (Result<Chunk, Error>) -> Void) -> Void,
         close: @escaping @Sendable () -> Void) {
        self.sendCallback = send
        self.readCallback = read
        self.closer = EnrollmentConnectionCloser(close)
    }

    nonisolated func close() { closer.close() }

    func send(_ bytes: Data, deadline: ContinuousClock.Instant) async throws {
        guard phase == .initial, !closer.isClosed, bytes.count == 161 else {
            close(); throw Failure.wrongPhase
        }
        phase = .sending
        do {
            let callback = sendCallback
            let _: Void = try await Self.bounded(deadline: deadline, closer: closer) { done in
                callback(bytes, done)
            }
            phase = .reading
        } catch {
            phase = .terminal; close(); throw error
        }
    }

    func read(_ maximum: Int, deadline: ContinuousClock.Instant) async throws -> Data? {
        guard phase == .reading, !closer.isClosed, (1...8192).contains(maximum) else {
            close(); throw Failure.wrongPhase
        }
        do {
            try Task.checkCancellation()
            guard ContinuousClock().now < deadline else { throw Failure.timedOut }
            if eof { phase = .terminal; return nil }
            phase = .receiving
            let callback = readCallback
            let chunk: Chunk = try await Self.bounded(deadline: deadline, closer: closer) { done in
                callback(maximum, done)
            }
            if let bytes = chunk.data, !bytes.isEmpty {
                guard bytes.count <= maximum else { throw Failure.invalidChunk }
                eof = chunk.eof
                phase = .reading
                return bytes
            }
            guard chunk.eof else { throw Failure.invalidChunk }
            phase = .terminal
            return nil
        } catch {
            phase = .terminal; close(); throw error
        }
    }

    private static func bounded<T: Sendable>(
        deadline: ContinuousClock.Instant, closer: EnrollmentConnectionCloser,
        start: @escaping @Sendable (@escaping @Sendable (Result<T, Error>) -> Void) -> Void
    ) async throws -> T {
        try Task.checkCancellation()
        guard ContinuousClock().now < deadline else { throw Failure.timedOut }
        let once = EnrollmentIOOnce<T>()
        guard closer.installWaiter({ once.finish(.failure(Failure.closed)) }) else {
            throw Failure.closed
        }
        defer { closer.clearWaiter() }
        let timer = Task {
            do {
                try await ContinuousClock().sleep(until: deadline)
                once.finish(.failure(Failure.timedOut), beforeResume: { closer.close() })
            } catch { /* completed operation cancelled its timer */ }
        }
        defer { timer.cancel() }
        let value: T = try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                guard once.install(continuation) else { return }
                guard !closer.isClosed else {
                    once.finish(.failure(Failure.closed))
                    return
                }
                start { result in once.finish(result) }
            }
        }, onCancel: {
            once.finish(.failure(CancellationError()), beforeResume: { closer.close() })
        })
        try Task.checkCancellation()
        guard !closer.isClosed else { throw Failure.closed }
        guard ContinuousClock().now < deadline else { throw Failure.timedOut }
        return value
    }
}

/// One close, no lock held while calling the transport.
private final class EnrollmentConnectionCloser: @unchecked Sendable {
    private let lock = NSLock()
    private var closed = false
    private var waiter: (@Sendable () -> Void)?
    private let cancel: @Sendable () -> Void
    init(_ cancel: @escaping @Sendable () -> Void) { self.cancel = cancel }
    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }
    func installWaiter(_ callback: @escaping @Sendable () -> Void) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !closed, waiter == nil else { return false }
        waiter = callback
        return true
    }
    func clearWaiter() {
        lock.lock(); defer { lock.unlock() }
        waiter = nil
    }
    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        let pending = waiter
        waiter = nil
        lock.unlock()
        cancel()
        pending?()
    }
}

/// Single terminal result even if the callback arrives twice, after timeout,
/// or before the continuation is installed. Cancellation closes the stream
/// before waking the waiter. No lock held while resuming a continuation.
private final class EnrollmentIOOnce<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var result: Result<T, Error>?
    private var finishing = false

    func install(_ value: CheckedContinuation<T, Error>) -> Bool {
        lock.lock()
        if let result, !finishing {
            lock.unlock()
            value.resume(with: result)
            return false
        }
        continuation = value
        let shouldStart = result == nil
        lock.unlock()
        return shouldStart
    }

    func finish(_ value: Result<T, Error>, beforeResume: () -> Void = {}) {
        lock.lock()
        guard result == nil else { lock.unlock(); return }
        result = value
        finishing = true
        lock.unlock()
        beforeResume()
        lock.lock()
        finishing = false
        let waiter = continuation
        continuation = nil
        lock.unlock()
        waiter?.resume(with: value)
    }
}
