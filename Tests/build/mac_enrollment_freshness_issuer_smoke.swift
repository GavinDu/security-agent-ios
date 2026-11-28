import CryptoKit
import Foundation

@main struct MacEnrollmentFreshnessIssuerSmoke {
    static func main() async throws {
        let server = Data(repeating: 42, count: 32).base64EncodedString()
        let client = Data(repeating: 7, count: 32).base64EncodedString()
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
        let result = await coordinator.resolve(id: plan.id, readback: inventory(server, plan.after), terminalWriteFenced: true)
        precondition(result == .committed)
        var stored: Data?
        let pin = try MacEnrollmentSignerPolicy.commission(server: server, readVerifiedServer: { server },
            readRecord: { stored }, insertIfAbsent: { stored = $0 }).signingPublicKey
        let record = stored!
        let session = try EnrollmentReceiptFreshnessSession(requestID: request, serverPublicKey: server,
            clientPublicKey: client, independentlyPinnedSigner: pin)
        let challenge = await session.challenge
        let owner = Fixture(server: server, peers: plan.after, authorized: challenge)
        var signerReads = 0
        var signerDrift = false
        let issuer = MacEnrollmentFreshnessIssuer(journal: journal, owner: owner,
            sign: { eligible, expected in
                try MacEnrollmentSignerPolicy.signFresh(eligible, expectedSigner: expected, readRecord: { record })
            }, readSigner: { serverKey in
                precondition(serverKey == server)
                signerReads += 1
                return signerDrift && signerReads % 2 == 0 ? Data(repeating: 1, count: 32) : pin
            })
        let response = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        let signed = response!
        let verified = try await session.verify(grantBytes: signed.grantBytes, grantSignature: signed.grantSignature,
            receiptBytes: signed.receipt.receiptBytes, receiptSignature: signed.receipt.signature, readPersistedPin: { pin })
        precondition(verified.requestID == request)
        let counts = await owner.counts()
        precondition(counts == [1, 2, 1])
        let wrongNonce = EnrollmentReceiptFreshnessSession.Challenge(nonce: Data(repeating: 8, count: 32),
            requestID: request, serverPublicKey: server, clientPublicKey: client)
        let unauthorized = await issuer.issue(intent: intent, challenge: wrongNonce, expectedSigner: pin)
        precondition(unauthorized == nil)
        let wrongPeer = EnrollmentReceiptFreshnessSession.Challenge(nonce: challenge.nonce,
            requestID: UUID(), serverPublicKey: server, clientPublicKey: client)
        let rejected = await issuer.issue(intent: intent, challenge: wrongPeer, expectedSigner: pin)
        precondition(rejected == nil)
        signerDrift = true
        let changed = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(changed == nil)
        signerDrift = false
        await owner.setDrift()
        let drift = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(drift == nil)
        let current = await coordinator.snapshot()
        let revoke = await coordinator.prepare(.revoke(plan.after[0]), expected: current,
            readback: inventory(server, plan.after), terminalWriteFenced: true)!
        let revoked = await coordinator.resolve(id: revoke.id, readback: inventory(server, []), terminalWriteFenced: true)
        precondition(revoked == .committed)
        let noSign = MacEnrollmentFreshnessIssuer(journal: journal, owner: owner,
            sign: { _, _ in fatalError("revoked receipt reached signing") }, readSigner: { _ in pin })
        let stale = await noSign.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(stale == nil)
        print("Challenge-bound Mac freshness grant issuance passed")
    }

    static func inventory(_ server: String, _ peers: [MacPeerAddressReservation]) -> MacPeerPublicInventory.Snapshot {
        MacPeerPublicInventory.decode(expectedServerKey: server, publicKeyOutput: Data((server + "\n").utf8),
            peersOutput: Data(peers.map { $0.publicKey + "\n" }.joined().utf8),
            allowedIPsOutput: Data(peers.map { $0.publicKey + "\t" + $0.ipv4CIDR + " " + $0.ipv6CIDR + "\n" }.joined().utf8))!
    }

    private actor Fixture: MacEnrollmentFreshnessOwner {
        enum Failure: Error { case denied }
        let server: String
        let peers: [MacPeerAddressReservation]
        let authorized: EnrollmentReceiptFreshnessSession.Challenge
        var acquires = 0, captures = 0, releases = 0, inLease = 0
        var drift = false
        init(server: String, peers: [MacPeerAddressReservation], authorized: EnrollmentReceiptFreshnessSession.Challenge) {
            self.server = server; self.peers = peers; self.authorized = authorized
        }
        func setDrift() { drift = true }
        func counts() -> [Int] { [acquires, captures, releases] }
        func acquire(serverPublicKey: String, intent: MacPeerMutationIntent) async throws -> MacPeerMutationLease {
            fatalError("generic lease cannot authorize freshness challenge")
        }
        func acquireFreshness(serverPublicKey: String, intent: MacPeerMutationIntent,
                              challenge: EnrollmentReceiptFreshnessSession.Challenge) async throws -> MacPeerMutationLease {
            guard serverPublicKey == server, challenge == authorized else { throw Failure.denied }
            acquires += 1; inLease = 0
            return .init(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
        }
        func initialInventory(lease: MacPeerMutationLease) async throws -> MacPeerMutationObservation {
            captures += 1; inLease += 1
            return .init(lease: lease, transactionID: nil,
                inventory: MacEnrollmentFreshnessIssuerSmoke.inventory(server, drift && inLease > 1 ? [] : peers))
        }
        func apply(plan: MacPeerRosterPlan, lease: MacPeerMutationLease) async throws { fatalError("no mutation") }
        func terminalInventory(lease: MacPeerMutationLease, transactionID: UUID) async throws -> MacPeerMutationObservation {
            fatalError("no mutation terminal")
        }
        func release(lease: MacPeerMutationLease) async { releases += 1 }
    }
}
