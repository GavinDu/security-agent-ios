import Foundation
import XCTest
@testable import AgentApp

final class CredentialShutdownBarrierTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    func testRetiredSettingsHoldLeaseUntilLateAcknowledgement() throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        var barrier: CredentialShutdownBarrier? = try .init(lease: CredentialLifetimeLease.acquire(in: root))
        weak var retired = barrier
        XCTAssertTrue(barrier!.beginSettings())
        XCTAssertFalse(barrier!.beginSettings())
        barrier!.retire()
        barrier = nil
        XCTAssertNotNil(retired)
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: root))
        retired?.settingsCompleted()
        XCTAssertNil(retired)
        let next = try CredentialLifetimeLease.acquire(in: root)
        withExtendedLifetime(next) {}
    }

    func testOnlyExactCancelledConnectionReleasesRetiredLease() throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let exact = NSObject()
        let other = NSObject()
        let barrier = try CredentialShutdownBarrier(lease: CredentialLifetimeLease.acquire(in: root))
        XCTAssertTrue(barrier.beginSettings())
        XCTAssertFalse(barrier.beginConnection(exact))
        XCTAssertTrue(barrier.settingsCompleted())
        XCTAssertFalse(barrier.settingsCompleted())
        XCTAssertTrue(barrier.beginConnection(exact))
        XCTAssertFalse(barrier.beginConnection(other))
        barrier.retire()
        barrier.connectionCancelled(other)
        barrier.settingsCompleted()
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: root))
        barrier.connectionCancelled(exact)
        let next = try CredentialLifetimeLease.acquire(in: root)
        barrier.retire()
        barrier.connectionCancelled(exact)
        XCTAssertFalse(barrier.beginConnection(other))
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: root))
        withExtendedLifetime(next) {}
    }

    func testAcknowledgementBeforeRetirementNeverReleasesActiveLease() throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let barrier = try CredentialShutdownBarrier(lease: CredentialLifetimeLease.acquire(in: root))
        let exact = NSObject()
        XCTAssertTrue(barrier.beginConnection(exact))
        barrier.connectionCancelled(exact)
        XCTAssertThrowsError(try CredentialLifetimeLease.acquire(in: root))
        barrier.retire()
        let next = try CredentialLifetimeLease.acquire(in: root)
        withExtendedLifetime(next) {}
    }
}
