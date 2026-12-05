import Foundation
import CryptoKit
import Network

/// Owns exactly one already-authenticated, started stream. This adapter
/// does not authenticate a connection, choose an endpoint, or grant access.
/// Its trusted caller must transfer exclusive ownership of the ready stream.
actor EnrollmentBoundedConnection {
    enum Failure: Error, Equatable { case closed, wrongPhase, timedOut, invalidChunk, invalidFrame }
    struct Chunk: Sendable {
        let data: Data?
        let eof: Bool
    }
    private enum Phase {
        case initial, sending, reading, receiving, continuationReceiving, continuationGrantReady, continuationFinishing, terminal
    }
    private var phase = Phase.initial
    private var eof = false
    private var continuationDeadline: ContinuousClock.Instant?
    private var continuationGrantDigest: Data?
    private let finalSendCallback: (@Sendable (Data, @escaping @Sendable (Result<Void, Error>) -> Void) -> Void)?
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
        self.finalSendCallback = { bytes, done in
            // TCP write half-close: the original read side remains available.
            connection.send(content: bytes, contentContext: .finalMessage, isComplete: true,
                completion: .contentProcessed { error in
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
         close: @escaping @Sendable () -> Void,
         finalSend: (@Sendable (Data, @escaping @Sendable (Result<Void, Error>) -> Void) -> Void)? = nil) {
        self.sendCallback = send
        self.finalSendCallback = finalSend
        self.readCallback = read
        self.closer = EnrollmentConnectionCloser(close)
    }

    nonisolated func close() { closer.close() }

    func send(_ bytes: Data, deadline: ContinuousClock.Instant) async throws {
        guard phase == .initial, !closer.isClosed, bytes.count == 161,
              bytes.prefix(4) != Data("SAPC".utf8) else {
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

    /// One SAPC request and one bounded SACG payload on the original stream.
    /// No EOF is permitted before terminal acknowledgment; bytes returned
    /// here are untrusted until the independent grant verifier accepts them.
    func receiveContinuationGrant(_ request: Data, deadline: ContinuousClock.Instant) async throws -> Data {
        guard phase == .initial, !closer.isClosed, finalSendCallback != nil,
              request.count == 161, request.prefix(4) == Data("SAPC".utf8) else {
            close(); throw Failure.wrongPhase
        }
        phase = .continuationReceiving
        continuationDeadline = deadline
        do {
            let callback = sendCallback
            let _: Void = try await Self.bounded(deadline: deadline, closer: closer) { done in
                callback(request, done)
            }
            let prefix = try await readContinuationExact(8, deadline: deadline)
            guard prefix.prefix(4) == Data("SACG".utf8) else { throw Failure.invalidFrame }
            let length = prefix.dropFirst(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard (1...8192).contains(length) else { throw Failure.invalidFrame }
            let payload = try await readContinuationExact(Int(length), deadline: deadline)
            continuationGrantDigest = Data(SHA256.hash(data: payload))
            phase = .continuationGrantReady
            return payload
        } catch {
            phase = .terminal; close(); throw error
        }
    }

    /// Send one already authenticated SACA payload and half-close the write
    /// side. Exact empty EOF from the owner is transport completion ONLY:
    /// never proof of remote settlement, marker retirement or VPN activation.
    /// This adapter never generates the cryptographic terminal proof.
    func transmitContinuationAcknowledgment(_ payload: Data, deadline: ContinuousClock.Instant) async throws {
        guard phase == .continuationGrantReady, !closer.isClosed,
              let originalDeadline = continuationDeadline, let callback = finalSendCallback,
              (1...8192).contains(payload.count) else {
            close(); throw Failure.wrongPhase
        }
        phase = .continuationFinishing
        let limit = min(deadline, originalDeadline)
        var frame = Data("SACA".utf8)
        let length = UInt32(payload.count)
        for shift in stride(from: 24, through: 0, by: -8) {
            frame.append(UInt8(truncatingIfNeeded: length >> shift))
        }
        frame.append(payload)
        let exactFrame = frame
        defer { phase = .terminal; close() }
        let _: Void = try await Self.bounded(deadline: limit, closer: closer) { done in
            callback(exactFrame, done)
        }
        let receive = readCallback
        let chunk: Chunk = try await Self.bounded(deadline: limit, closer: closer) { done in
            receive(1, done)
        }
        guard chunk.eof, chunk.data?.isEmpty ?? true else { throw Failure.invalidFrame }
    }

    /// Compose transport with the pinned receipt verifier. The exact
    /// received grant must equal the independently verified grant, and
    /// the same acknowledgment bytes are used for send and verification.
    /// The trusted owner must maintain actual local/remote custody, not
    /// treat these callbacks as a fence. Result is historical evidence only.
    func receiveVerifiedContinuationSettlement(_ acknowledgment: Data,
        grant: EnrollmentContinuationGrantPolicy.VerifiedGrant,
        expected: EnrollmentContinuationGrantPolicy.TerminalCommitment,
        readPersistedPin: () throws -> Data, verifyOwner: () throws -> Void)
        async throws -> EnrollmentContinuationGrantPolicy.VerifiedSettlement {
        guard phase == .continuationGrantReady, !closer.isClosed,
              continuationGrantDigest == grant.transcriptDigest else {
            close(); throw Failure.wrongPhase
        }
        // No suspension before the one-shot transport transition.
        do {
            try Task.checkCancellation()
            try verifyOwner()
            guard try readPersistedPin() == grant.receipt.signingPublicKey else {
                throw EnrollmentContinuationGrantPolicy.Failure.pinChanged
            }
            let bytes = try await receiveContinuationSettlement(acknowledgment, deadline: grant.deadline)
            return try EnrollmentContinuationGrantPolicy.verifySettlement(bytes, grant: grant,
                exactAcknowledgment: acknowledgment, expected: expected,
                readPersistedPin: readPersistedPin, verifyOwner: verifyOwner)
        } catch {
            phase = .terminal; close(); throw error
        }
    }

    /// Settlement-required path: one SACA half-close, exactly one bounded
    /// SACS frame and exact EOF on the original stream. Empty EOF is failure.
    /// Returned payload remains untrusted until pinned signature verification.
    /// This never falls back to the legacy EOF-only transport completion.
    func receiveContinuationSettlement(_ payload: Data, deadline: ContinuousClock.Instant) async throws -> Data {
        guard phase == .continuationGrantReady, !closer.isClosed,
              let originalDeadline = continuationDeadline, let callback = finalSendCallback,
              (1...8192).contains(payload.count) else {
            close(); throw Failure.wrongPhase
        }
        phase = .continuationFinishing
        let limit = min(deadline, originalDeadline)
        var frame = Data("SACA".utf8)
        let length = UInt32(payload.count)
        for shift in stride(from: 24, through: 0, by: -8) {
            frame.append(UInt8(truncatingIfNeeded: length >> shift))
        }
        frame.append(payload)
        let exactFrame = frame
        defer { phase = .terminal; close() }
        let _: Void = try await Self.bounded(deadline: limit, closer: closer) { done in
            callback(exactFrame, done)
        }
        let prefix = try await readContinuationExact(8, deadline: limit)
        guard prefix.prefix(4) == Data("SACS".utf8) else { throw Failure.invalidFrame }
        let count = prefix.dropFirst(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard (1...8192).contains(count) else { throw Failure.invalidFrame }
        // Network.framework can coalesce the last data and EOF. Accept
        // that only at the exact end of the bounded settlement payload.
        var bytes = Data()
        var ended = false
        while bytes.count < Int(count) {
            let maximum = Int(count) - bytes.count
            let receive = readCallback
            let chunk: Chunk = try await Self.bounded(deadline: limit, closer: closer) { done in
                receive(maximum, done)
            }
            guard let data = chunk.data, !data.isEmpty, data.count <= maximum else { throw Failure.invalidChunk }
            bytes.append(data)
            if chunk.eof {
                guard bytes.count == Int(count) else { throw Failure.invalidChunk }
                ended = true
            }
        }
        if !ended {
            let receive = readCallback
            let chunk: Chunk = try await Self.bounded(deadline: limit, closer: closer) { done in
                receive(1, done)
            }
            guard chunk.eof, chunk.data?.isEmpty ?? true else { throw Failure.invalidFrame }
        }
        return bytes
    }

    private func readContinuationExact(_ count: Int, deadline: ContinuousClock.Instant) async throws -> Data {
        var bytes = Data()
        while bytes.count < count {
            let maximum = count - bytes.count
            let receive = readCallback
            let chunk: Chunk = try await Self.bounded(deadline: deadline, closer: closer) { done in
                receive(maximum, done)
            }
            guard !chunk.eof, let data = chunk.data, !data.isEmpty, data.count <= maximum else {
                throw Failure.invalidChunk
            }
            bytes.append(data)
        }
        return bytes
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
