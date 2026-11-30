import Foundation

/// Queue-confined, one-session ownership barrier. Holds the lifetime lock
/// beyond logical teardown until the exact submitted settings operation
/// returns and the exact NWConnection reaches cancelled. Not proof of
/// utun read completion, remote packet delivery, or terminal OS VPN status.
final class CredentialShutdownBarrier {
    private var lease: CredentialLifetimeLease?
    private var settingsPending = false
    private var settingsSubmitted = false
    private var connection: AnyObject?
    private var connectionSubmitted = false
    private var retired = false
    // Fail closed if the OS never acknowledges a submitted operation.
    // At most one such barrier can hold the stable lifetime lock in this
    // process. Process exit releases it, not a timeout or a new start.
    private var quarantine: CredentialShutdownBarrier?

    init(lease: CredentialLifetimeLease) { self.lease = lease }

    func beginSettings() -> Bool {
        guard !retired, !settingsSubmitted, lease != nil else { return false }
        settingsSubmitted = true
        settingsPending = true
        return true
    }

    @discardableResult
    func settingsCompleted() -> Bool {
        guard settingsPending else { return false }
        settingsPending = false
        releaseIfSettled()
        return true
    }

    func beginConnection(_ exact: AnyObject) -> Bool {
        guard !retired, !connectionSubmitted, !settingsPending, lease != nil else { return false }
        connectionSubmitted = true
        connection = exact
        return true
    }

    func connectionCancelled(_ exact: AnyObject) {
        guard connection === exact else { return }
        connection = nil
        releaseIfSettled()
    }

    /// Caller has invalidated the epoch and destroyed the codec. Retain
    /// outstanding native owners and the lease even if the provider drops
    /// its transport after stop completion.
    func retire() {
        retired = true
        if settingsPending || connection != nil { quarantine = self }
        releaseIfSettled()
    }

    private func releaseIfSettled() {
        guard retired, !settingsPending, connection == nil else { return }
        lease = nil
        quarantine = nil
    }
}
