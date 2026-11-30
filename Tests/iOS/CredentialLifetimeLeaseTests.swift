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

    func testMutationOrderAndJournalFailureReleaseBothDescriptors() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        enum Pending: Error { case marker }
        var active: CredentialLifetimeLease? = try CredentialLifetimeLease.acquire(in: directory)
        XCTAssertNotNil(active)
        XCTAssertThrowsError(try CredentialLifetimeLease.acquireMutation(in: directory) { XCTFail("busy lifetime continued") })
        var preference: CredentialLifetimeLease? = try CredentialLifetimeLease.acquire(in: directory, domain: .preferenceWrite)
        XCTAssertNotNil(preference)
        preference = nil
        active = nil
        XCTAssertThrowsError(try CredentialLifetimeLease.acquireMutation(in: directory) { throw Pending.marker })
        let both = try CredentialLifetimeLease.acquireMutation(in: directory) {}
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: directory))
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: directory, domain: .preferenceWrite))
        withExtendedLifetime(both) {}
    }

}
