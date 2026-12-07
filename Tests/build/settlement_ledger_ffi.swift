import Foundation
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif

private func canonicalFixtureURL(_ url: URL) throws -> URL {
#if canImport(Darwin)
    guard let resolved = url.path.withCString({ Darwin.realpath($0, nil) }) else {
        throw SmokeFailure.ledger
    }
    defer { Darwin.free(UnsafeMutableRawPointer(resolved)) }
    return URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
#else
    return url.resolvingSymlinksInPath().standardizedFileURL
#endif
}

private typealias Policy = EnrollmentContinuationGrantPolicy
private enum SmokeFailure: Error { case ledger, assertion }

/// Fixture-only owner of one opaque Rust request scope. Actor callbacks
/// access it serially, under this test's independently fixed request ID.
/// No default-product linkage, privileged path or pointer export.
private final class LedgerFixture: @unchecked Sendable {
    private let scope: UnsafeMutableRawPointer
    private let request: UUID
    private let lock = NSLock()

    init(root: URL, request: UUID) throws {
        self.request = request
        let path = Data(root.path.utf8)
        var uuid = request.uuid
        let result = path.withUnsafeBytes { p in
            withUnsafeBytes(of: &uuid) { id in
                sa_settlement_ledger_smoke_open(p.bindMemory(to: UInt8.self).baseAddress, p.count,
                    id.bindMemory(to: UInt8.self).baseAddress, id.count)
            }
        }
        guard let result else { throw SmokeFailure.ledger }
        scope = result
        print("ledger fixture opened")
    }

    deinit { sa_settlement_ledger_smoke_close(scope) }

    func read(_ id: UUID) throws -> Data? {
        guard id == request else { throw SmokeFailure.ledger }
        lock.lock(); defer { lock.unlock() }
        var output = [UInt8](repeating: 0, count: 2048)
        let count = output.withUnsafeMutableBufferPointer {
            sa_settlement_ledger_smoke_read(scope, $0.baseAddress, $0.count)
        }
        guard count >= 0, count <= output.count else { print("ledger read failed: \\(count)"); throw SmokeFailure.ledger }
        return count == 0 ? nil : Data(output.prefix(count))
    }

    func insert(_ id: UUID, _ record: Data) throws -> ImmutableIdentityInstaller.InsertResult {
        guard id == request else { throw SmokeFailure.ledger }
        lock.lock(); defer { lock.unlock() }
        let result = record.withUnsafeBytes {
            sa_settlement_ledger_smoke_insert(scope, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        switch result {
        case 1: print("ledger insert succeeded: \\(record.count) bytes"); return .inserted
        case 0: print("ledger occupied"); return .alreadyExists
        default: print("ledger insert failed: \\(result), \\(record.count) bytes"); throw SmokeFailure.ledger
        }
    }
}

@main
struct SettlementLedgerSmoke {
    static func main() async throws {
        let fm = FileManager.default
        // Resolve symlinks after creating the child. On macOS, the temporary
        // directory commonly traverses /var -> /private/var; string
        // standardization alone does not resolve that filesystem alias.
        // The Rust ledger intentionally rejects non-canonical paths.
        let tempRoot = fm.temporaryDirectory.resolvingSymlinksInPath().standardizedFileURL
        let requestedRoot = tempRoot.appendingPathComponent("settlement-\\(UUID())").standardizedFileURL
        try fm.createDirectory(at: requestedRoot, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        // Foundation's resolvingSymlinksInPath can retain macOS's /var
        // alias for an existing child. POSIX realpath provides the same
        // canonicalization used by Rust std::fs::canonicalize.
        let root = try canonicalFixtureURL(requestedRoot)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
        let rootAttributes = try fm.attributesOfItem(atPath: root.path)
        guard (rootAttributes[.posixPermissions] as? NSNumber)?.intValue == 0o700 else {
            throw SmokeFailure.ledger
        }
        defer { try? fm.removeItem(at: root) }
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation
        let expected = MacEnrollmentAddressReceipt.Expected(requestID: UUID(), transactionID: UUID(),
            serverPublicKey: Data(repeating: 42, count: 32).base64EncodedString(),
            clientPublicKey: Data(repeating: 7, count: 32).base64EncodedString(),
            rosterEpoch: UUID(), revision: 8, slot: 3)
        let session = try Policy.ClientSession(expected: expected, generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context
        let receipt = try JSONSerialization.data(withJSONObject: ["version": 1, "kind": "enrollment-committed",
            "requestID": expected.requestID.uuidString, "transactionID": expected.transactionID.uuidString,
            "serverPublicKey": expected.serverPublicKey, "clientPublicKey": expected.clientPublicKey,
            "rosterEpoch": expected.rosterEpoch.uuidString, "revision": expected.revision, "slot": Int(expected.slot)],
            options: [.sortedKeys])
        let grantBytes = try Policy.issue(context: context, leaseID: UUID(),
            serverChallenge: Data(repeating: 9, count: 32), lifetimeMilliseconds: 30_000,
            receiptBytes: receipt, receiptSignature: signer.signature(for:
                VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: receipt)),
            signingKey: signer, independentlyPinnedSigner: pin, authenticatedExporter: exporter, verifyOwner: {})
        let grant = try await session.verify(grantBytes, readPersistedPin: { pin })
        let commitment = Policy.TerminalCommitment(dispatchID: UUID(), commitID: UUID(),
            observationDigest: Data(repeating: 11, count: 32))
        let ack = try await session.terminalAcknowledgment(expected: commitment,
            readCommitment: { commitment }, readPersistedPin: { pin }, verifyOwner: {})
        let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: grantBytes,
            expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        let settlement: Data
        do {
            let ledger = try LedgerFixture(root: root, request: expected.requestID)
            settlement = try await verifier.verifyAndSettle(ack, expected: commitment,
                readExpectedCommitment: { commitment }, signingKey: signer, readPersistedSigner: { pin },
                verifyOwner: {}, readRecord: ledger.read, insertIfAbsent: ledger.insert)
        }
        let result = try Policy.verifySettlement(settlement, grant: grant, exactAcknowledgment: ack,
            expected: commitment, readPersistedPin: { pin }, verifyOwner: {})
        let reopened = try LedgerFixture(root: root, request: expected.requestID)
        guard let record = try reopened.read(expected.requestID),
              result.recordDigest == Data(SHA256.hash(data: record)) else { throw SmokeFailure.assertion }
        let restarted = try Policy.TerminalVerifier(context: context, exactIssuedGrant: grantBytes,
            expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        do {
            _ = try await restarted.verifyAndSettle(ack, expected: commitment,
                readExpectedCommitment: { commitment }, signingKey: signer, readPersistedSigner: { pin },
                verifyOwner: {}, readRecord: reopened.read, insertIfAbsent: reopened.insert)
            throw SmokeFailure.assertion
        } catch Policy.Failure.alreadySettled {}
        guard try reopened.read(expected.requestID) == record else { throw SmokeFailure.assertion }

        // Interrupted creation is not absent, and cannot issue a new record.
        let partialID = UUID()
        let partialName = partialID.uuidString.lowercased().replacingOccurrences(of: "-", with: "") + ".settled"
        guard fm.createFile(atPath: root.appendingPathComponent(partialName).path,
                            contents: Data(), attributes: [.posixPermissions: 0o600]) else { throw SmokeFailure.assertion }
        let partial = try LedgerFixture(root: root, request: partialID)
        do { _ = try partial.read(partialID); throw SmokeFailure.assertion }
        catch SmokeFailure.ledger {}
        do { _ = try partial.insert(partialID, record); throw SmokeFailure.assertion }
        catch SmokeFailure.ledger {}
        print("Rust filesystem settlement linked Swift cryptographic policy: verified exact readback, restart replay and partial-record refusal")
    }
}
