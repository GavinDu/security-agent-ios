import Foundation
import XCTest
@testable import AgentApp

final class CredentialLifetimeLeaseTests: XCTestCase {
    func testExclusiveDescriptorLifetimeAndUnavailableDirectory() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: nil))
        var lease: CredentialLifetimeLease? = try CredentialLifetimeLease.acquire(in: directory)
        XCTAssertNotNil(lease)
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: directory)) {
            XCTAssertEqual($0 as? CredentialLifetimeLease.Failure, .busy)
        }
        lease = nil
        let next = try CredentialLifetimeLease.acquire(in: directory)
        withExtendedLifetime(next) {}
    }
}
