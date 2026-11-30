import Foundation
import Darwin

/// Cooperative, nonblocking lifetime exclusion within the trusted App Group.
/// A descriptor is owned by exactly one lease and closed on deinit, including
/// process death. Never unlink or replace the lock file. This is not a
/// defense against a compromised group member or proof that OS callbacks
/// have drained. Every participating writer must use the same stable inode.
final class CredentialLifetimeLease {
    enum Failure: Error, Equatable { case unavailable, unsafeFile, busy }
    private let descriptor: Int32
    private init(descriptor: Int32) { self.descriptor = descriptor }
    deinit { _ = Darwin.close(descriptor) }

    enum Domain { case lifetime, preferenceWrite }

    static func acquire(in directory: URL?, domain: Domain = .lifetime) throws -> CredentialLifetimeLease {
        guard let directory, directory.isFileURL else { throw Failure.unavailable }
        let name = domain == .lifetime ? "credential-lifetime-v1.lock" : "credential-preference-v1.lock"
        let path = directory.appendingPathComponent(name, isDirectory: false).path
        // App Group path is supplied by the OS in production. Do not follow
        // a symlink at the lock name, truncate content, or expose the fd.
        let fd = Darwin.open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, mode_t(0o600))
        guard fd >= 0 else { throw Failure.unavailable }
        var transferred = false
        defer { if !transferred { _ = Darwin.close(fd) } }
        func checkedStat() throws -> stat {
            var opened = stat()
            var named = stat()
            guard Darwin.fstat(fd, &opened) == 0, Darwin.lstat(path, &named) == 0,
                  (opened.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
                  (named.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
                  opened.st_uid == geteuid(), opened.st_nlink == 1, named.st_nlink == 1,
                  (opened.st_mode & mode_t(0o777)) == mode_t(0o600),
                  opened.st_dev == named.st_dev, opened.st_ino == named.st_ino else {
                throw Failure.unsafeFile
            }
            return opened
        }
        let before = try checkedStat()
        // Use the same unqualified Darwin function as the roster journal;
        // Darwin.flock resolves to the imported C struct on Apple Swift.
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            if errno == EWOULDBLOCK || errno == EAGAIN { throw Failure.busy }
            throw Failure.unavailable
        }
        let after = try checkedStat()
        guard before.st_dev == after.st_dev, before.st_ino == after.st_ino else { throw Failure.unsafeFile }
        transferred = true
        return CredentialLifetimeLease(descriptor: fd)
    }

    /// Single acquisition order; neither lock waits. The caller retains
    /// both descriptors through the entire cooperating mutation.
    static func acquireMutation(in directory: URL?,
                                verifyPreferenceClear: () throws -> Void) throws -> [CredentialLifetimeLease] {
        let preference = try acquire(in: directory, domain: .preferenceWrite)
        let lifetime = try acquire(in: directory)
        try verifyPreferenceClear()
        return [preference, lifetime]
    }

}
