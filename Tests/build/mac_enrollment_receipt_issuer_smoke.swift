import Foundation
import CryptoKit

@main struct MacEnrollmentReceiptIssuerSmoke {
    static func main() async throws {
        let server = key(42), client = key(7)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let journal = MacPeerRosterJournal(directory: dir, serverPublicKey: server)
        try journal.bootstrap(observed: [])
        let coordinator = MacPeerRosterCoordinator(journal: journal)!
        let prior = await coordinator.snapshot()
        let request = UUID()
        let intent = MacPeerMutationIntent.enroll(requestID: request, expected: prior, clientPublicKey: client)
        let plan = await coordinator.prepare(.enroll(publicKey: client), expected: prior,
            readback: inventory(server, []), terminalWriteFenced: true, enrollmentRequestID: request)!
        let pending = try journal.load()
        let lease = MacPeerMutationLease(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
        let pendingObservation = MacPeerMutationObservation(lease: lease, transactionID: nil,
            inventory: inventory(server, plan.after))
        precondition(MacEnrollmentReceiptEligibility.current(record: pending, lease: lease, observation: pendingObservation) == nil)
        let result = await coordinator.resolve(id: plan.id, readback: inventory(server, plan.after), terminalWriteFenced: true)
        precondition(result == .committed)
        let committed = try journal.load()
        let receipt = committed.enrollmentLedger!.latestReceipt!
        let eligible = MacEnrollmentReceiptEligibility.current(record: committed, lease: lease, observation: pendingObservation)!
        precondition(eligible.receipt == receipt)
        let wrongTx = MacPeerMutationObservation(lease: lease, transactionID: plan.id, inventory: pendingObservation.inventory)
        precondition(MacEnrollmentReceiptEligibility.current(record: committed, lease: lease, observation: wrongTx) == nil)
        let wrongGen = MacPeerMutationLease(id: lease.id, daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
        precondition(MacEnrollmentReceiptEligibility.current(record: committed, lease: wrongGen, observation: pendingObservation) == nil)
        let wrongIntent = MacPeerMutationLease(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server,
            intent: .enroll(requestID: UUID(), expected: prior, clientPublicKey: client))
        precondition(MacEnrollmentReceiptEligibility.current(record: committed, lease: wrongIntent,
            observation: .init(lease: wrongIntent, transactionID: nil, inventory: pendingObservation.inventory)) == nil)
        var stored: Data?
        let identity = try MacEnrollmentSignerPolicy.commission(server: server, readVerifiedServer: { server },
            readRecord: { stored }, insertIfAbsent: { stored = $0 })
        let signer = identity.signingPublicKey
        let record = stored!
        let owner = Fixture(server: server, peers: plan.after)
        let issuer = MacEnrollmentReceiptIssuer(journal: journal, owner: owner, sign: { eligible, expected in
            try MacEnrollmentSignerPolicy.sign(eligible, expectedSigner: expected, readRecord: { record })
        })
        let signed = await issuer.issue(intent: intent, expectedSigner: signer)
        precondition(signed?.receiptBytes == receipt.canonicalBytes())
        let wire = signed!.canonicalWireBytes()!
        let trust = VerifiedEnrollmentReceiptPolicy.TrustContext(signingPublicKey: signer,
            expected: .init(requestID: request, transactionID: receipt.transactionID,
                serverPublicKey: server, clientPublicKey: client, rosterEpoch: prior.epoch,
                revision: prior.revision + 1, slot: receipt.slot))
        precondition(MacSignedEnrollmentReceipt.decodeUntrusted(wire, trust: trust) == signed)
        precondition(MacSignedEnrollmentReceipt.decodeUntrusted(Data(repeating: 0, count: 4097), trust: trust) == nil)
        var extra = try JSONSerialization.jsonObject(with: wire) as! [String: Any]
        extra["signingPublicKey"] = signer.base64EncodedString()
        let injected = try JSONSerialization.data(withJSONObject: extra, options: [.sortedKeys])
        precondition(MacSignedEnrollmentReceipt.decodeUntrusted(injected, trust: trust) == nil)
        precondition(MacSignedEnrollmentReceipt.decodeUntrusted(wire, trust: .init(
            signingPublicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, expected: trust.expected)) == nil)
        let counts = await owner.counts()
        precondition(counts == [1, 2, 1])
        let refused = await issuer.issue(intent: intent, expectedSigner: Data(repeating: 1, count: 32))
        precondition(refused == nil)
        await owner.driftAfterFirst()
        let drift = await issuer.issue(intent: intent, expectedSigner: signer)
        precondition(drift == nil)
        let current = await coordinator.snapshot()
        let revocation = await coordinator.prepare(.revoke(receipt.publicReservation), expected: current,
            readback: inventory(server, current.peers), terminalWriteFenced: true)!
        let rolled = await coordinator.resolve(id: revocation.id, readback: inventory(server, []), terminalWriteFenced: true)
        precondition(rolled == .committed)
        let revoked = try journal.load()
        precondition(MacEnrollmentReceiptEligibility.current(record: revoked, lease: lease, observation: pendingObservation) == nil)
        let noSign = MacEnrollmentReceiptIssuer(journal: journal, owner: owner, sign: { _, _ in
            fatalError("revoked receipt reached signing")
        })
        let stale = await noSign.issue(intent: intent, expectedSigner: signer)
        precondition(stale == nil)
        var reads = 0
        do {
            _ = try MacEnrollmentSignerPolicy.sign(eligible, expectedSigner: signer, readRecord: {
                reads += 1
                return reads == 1 ? record : nil
            })
            fatalError("changed signer record accepted")
        } catch MacEnrollmentSignerPolicy.Failure.conflictingSigner {}
        print("Lease-bound committed enrollment receipt issuance passed")
    }

    static func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }
    static func inventory(_ server: String, _ peers: [MacPeerAddressReservation]) -> MacPeerPublicInventory.Snapshot {
        MacPeerPublicInventory.decode(expectedServerKey: server, publicKeyOutput: Data((server + "\n").utf8),
            peersOutput: Data(peers.map { $0.publicKey + "\n" }.joined().utf8),
            allowedIPsOutput: Data(peers.map { $0.publicKey + "\t" + $0.ipv4CIDR + " " + $0.ipv6CIDR + "\n" }.joined().utf8))!
    }
    private actor Fixture: MacPeerMutationOwner {
        let server: String
        let peers: [MacPeerAddressReservation]
        var acquisitions = 0, captures = 0, releases = 0
        var drift = false
        var captureInLease = 0
        init(server: String, peers: [MacPeerAddressReservation]) { self.server = server; self.peers = peers }
        func driftAfterFirst() { drift = true }
        func counts() -> [Int] { [acquisitions, captures, releases] }
        func acquire(serverPublicKey: String, intent: MacPeerMutationIntent) async throws -> MacPeerMutationLease {
            acquisitions += 1
            captureInLease = 0
            return .init(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
        }
        func initialInventory(lease: MacPeerMutationLease) async throws -> MacPeerMutationObservation {
            captures += 1
            captureInLease += 1
            return .init(lease: lease, transactionID: nil,
                inventory: MacEnrollmentReceiptIssuerSmoke.inventory(server, drift && captureInLease > 1 ? [] : peers))
        }
        func apply(plan: MacPeerRosterPlan, lease: MacPeerMutationLease) async throws { fatalError("read-only issuer dispatched") }
        func terminalInventory(lease: MacPeerMutationLease, transactionID: UUID) async throws -> MacPeerMutationObservation {
            fatalError("read-only issuer used mutation terminal")
        }
        func release(lease: MacPeerMutationLease) async { releases += 1 }
    }
}
