import Foundation
import Network

@main
struct CredentialShutdownBarrierSmoke {
    static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let queue = DispatchQueue(label: "credential-shutdown-smoke")
        let cancelled = DispatchSemaphore(value: 0)
        let barrier = try CredentialShutdownBarrier(lease: CredentialLifetimeLease.acquire(in: root))
        let connection = NWConnection(host: .ipv4(IPv4Address("127.0.0.1")!), port: 9, using: .udp)
        try queue.sync {
            precondition(barrier.beginSettings())
            barrier.settingsCompleted()
            precondition(barrier.beginConnection(connection))
            connection.stateUpdateHandler = { [weak connection] state in
                if case .cancelled = state, let connection {
                    barrier.connectionCancelled(connection)
                    connection.stateUpdateHandler = nil
                    cancelled.signal()
                }
            }
            connection.start(queue: queue)
            barrier.retire()
            // Cancellation requested on this same queue; the terminal
            // callback cannot execute until after this assertion.
            connection.cancel()
            do {
                _ = try CredentialLifetimeLease.acquire(in: root)
                preconditionFailure("released before cancellation acknowledgement")
            } catch CredentialLifetimeLease.Failure.busy {}
        }
        precondition(cancelled.wait(timeout: .now() + .seconds(5)) == .success,
                     "native cancellation acknowledgement missing")
        let next = try CredentialLifetimeLease.acquire(in: root)
        withExtendedLifetime(next) {}
        print("Credential shutdown barrier native UDP cancellation acknowledgement passed")
    }
}
