import Foundation
import CryptoKit
import XCTest
@testable import AgentApp

final class EnrollmentContinuationGrantTests: XCTestCase {
    private typealias Policy = EnrollmentContinuationGrantPolicy

    private func expected() -> MacEnrollmentAddressReceipt.Expected {
        .init(requestID: UUID(), transactionID: UUID(),
            serverPublicKey: Data(repeating: 42, count: 32).base64EncodedString(),
            clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString(),
            rosterEpoch: UUID(), revision: 8, slot: 3)
    }

    private func receipt(_ e: MacEnrollmentAddressReceipt.Expected) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["version": 1, "kind": "enrollment-committed",
            "requestID": e.requestID.uuidString, "transactionID": e.transactionID.uuidString,
            "serverPublicKey": e.serverPublicKey, "clientPublicKey": e.clientPublicKey,
            "rosterEpoch": e.rosterEpoch.uuidString, "revision": e.revision, "slot": Int(e.slot)],
            options: [.sortedKeys])
    }

    private func wire(_ context: Policy.Context, signer: Curve25519.Signing.PrivateKey,
        exporter: SymmetricKey, lease: UUID = UUID(), lifetime: UInt32 = 10_000,
        owner: () throws -> Void = {}) throws -> Data {
        let bytes = try receipt(context.expected)
        return try Policy.issue(context: context, leaseID: lease, serverChallenge: Data(repeating: 9, count: 32),
            lifetimeMilliseconds: lifetime, receiptBytes: bytes,
            receiptSignature: signer.signature(for: VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: bytes)),
            signingKey: signer, independentlyPinnedSigner: signer.publicKey.rawRepresentation,
            authenticatedExporter: exporter, verifyOwner: owner)
    }

    func testExactGrantAndReplay() async throws {
        let expected = expected(), signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, lease = UUID()
        let session = try Policy.ClientSession(expected: expected, generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context
        XCTAssertEqual(try context.requestFrame().prefix(4), Data("SAPC".utf8))
        let bytes = try wire(context, signer: signer, exporter: exporter, lease: lease)
        let grant = try await session.verify(bytes, readPersistedPin: { pin })
        XCTAssertEqual(grant.leaseID, lease)
        XCTAssertTrue(grant.receipt.matches(expected))
        XCTAssertEqual(grant.transcriptDigest, Data(SHA256.hash(data: bytes)))
        do { _ = try await session.verify(bytes, readPersistedPin: { pin }); XCTFail("replayed") }
        catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
    }

    func testIndependentNonceGenerationPinAndChannel() async throws {
        let e = expected(), signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation
        for mode in 0..<6 {
            let generation = UUID()
            let session = try Policy.ClientSession(expected: e, generation: generation,
                independentlyPinnedSigner: pin, authenticatedExporter: exporter)
            let c = await session.context
            let wrong = Policy.Context(expected: e, generation: mode == 0 ? UUID() : generation,
                clientNonce: mode == 1 ? Data(repeating: 6, count: 32) : c.clientNonce)
            let bytes = try wire(wrong, signer: mode == 5 ? Curve25519.Signing.PrivateKey() : signer,
                exporter: mode == 2 ? SymmetricKey(size: .bits256) : exporter)
            var reads = 0
            do {
                _ = try await session.verify(mode == 4 ? bytes + Data([0]) : bytes, readPersistedPin: {
                    reads += 1
                    return mode == 3 && reads == 2 ? Data(repeating: 4, count: 32) : pin
                })
                XCTFail("invalid grant accepted: \(mode)")
            } catch {
                XCTAssertEqual(error as? Policy.Failure,
                    mode == 2 ? .invalidChannel : mode == 3 ? .pinChanged : mode == 5 ? .invalidSignature : .invalidGrant)
            }
            do { _ = try await session.verify(bytes, readPersistedPin: { pin }); XCTFail("reused") }
            catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        }
    }

    func testLifetimeStartsBeforeGrantAndOwnerLossPreventsIssue() async throws {
        final class Clock: @unchecked Sendable { var value = ContinuousClock().now }
        let clock = Clock(), e = expected(), signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation
        let session = try Policy.ClientSession(expected: e, generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter, now: { clock.value })
        let context = await session.context
        var checks = 0
        enum Lost: Error { case owner }
        XCTAssertThrowsError(try wire(context, signer: signer, exporter: exporter, owner: {
            checks += 1
            if checks == 2 { throw Lost.owner }
        }))
        XCTAssertEqual(checks, 2)
        XCTAssertThrowsError(try wire(context, signer: signer, exporter: exporter, lifetime: 30_001))
        let bytes = try wire(context, signer: signer, exporter: exporter, lifetime: 100)
        clock.value = clock.value.advanced(by: .milliseconds(101))
        do { _ = try await session.verify(bytes, readPersistedPin: { pin }); XCTFail("late grant") }
        catch { XCTAssertEqual(error as? Policy.Failure, .expired) }
    }
}
