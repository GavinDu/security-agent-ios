import Foundation
import Darwin

@main
struct CredentialLifetimeLeaseSmoke {
    static func main() throws {
        if CommandLine.arguments.count == 3 {
            let directory = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            do {
                let lease = try CredentialLifetimeLease.acquire(in: directory)
                withExtendedLifetime(lease) {}
                exit(0)
            } catch CredentialLifetimeLease.Failure.busy { exit(42) }
            catch { exit(43) }
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        func child() throws -> Int32 {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            process.arguments = ["child", root.path]
            try process.run()
            process.waitUntilExit()
            precondition(process.terminationReason == .exit)
            return process.terminationStatus
        }
        var lease: CredentialLifetimeLease? = try CredentialLifetimeLease.acquire(in: root)
        precondition(lease != nil)
        let held = try child()
        precondition(held == 42, "independent process must be excluded")
        do {
            _ = try CredentialLifetimeLease.acquire(in: root)
            preconditionFailure("second descriptor acquired")
        } catch CredentialLifetimeLease.Failure.busy {}
        lease = nil
        let released = try child()
        precondition(released == 0, "independent process must acquire after release")
        let file = root.appendingPathComponent("credential-lifetime-v1.lock")
        // Only a disposable fixture may remove a lock after all owners exit.
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: root.appendingPathComponent("target"))
        do {
            _ = try CredentialLifetimeLease.acquire(in: root)
            preconditionFailure("symlink accepted")
        } catch CredentialLifetimeLease.Failure.unavailable {}
        try FileManager.default.removeItem(at: file)
        try Data().write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        do {
            _ = try CredentialLifetimeLease.acquire(in: root)
            preconditionFailure("unsafe mode accepted")
        } catch CredentialLifetimeLease.Failure.unsafeFile {}
        print("Credential lifetime exclusion across independent Mac processes passed")
    }
}
