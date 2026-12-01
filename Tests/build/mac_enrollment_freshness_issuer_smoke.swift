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
        precondition(response == .finished(.delivered))
        let wire = await owner.deliveredWire()!
        let verified = try await session.verifyWire(wire, readPersistedPin: { pin })
        precondition(verified.requestID == request)
        let counts = await owner.counts()
        precondition(counts == [1, 2, 1, 0])
        let wrongNonce = EnrollmentReceiptFreshnessSession.Challenge(nonce: Data(repeating: 8, count: 32),
            requestID: request, serverPublicKey: server, clientPublicKey: client)
        let unauthorized = await issuer.issue(intent: intent, challenge: wrongNonce, expectedSigner: pin)
        precondition(unauthorized == .refused)
        let wrongPeer = EnrollmentReceiptFreshnessSession.Challenge(nonce: challenge.nonce,
            requestID: UUID(), serverPublicKey: server, clientPublicKey: client)
        let rejected = await issuer.issue(intent: intent, challenge: wrongPeer, expectedSigner: pin)
        precondition(rejected == .refused)
        for disposition in [MacFreshnessFinishDisposition.refused, .expired, .quarantined, .ambiguous] {
            await owner.setFinish(disposition)
            let outcome = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
            precondition(outcome == .finished(disposition))
            let delivered = await owner.deliveredWire()
            precondition(delivered == nil)
        }
        await owner.setFinish(.delivered)
        // Cancellation after acquiring the real handle must still call
        // exactly one abort, without attempting a reply.
        await owner.setCancelOnAcquire()
        let cancelled = await Task {
            await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        }.value
        precondition(cancelled == .aborted(.cancelled, .contained))
        // Cancellation during the terminal write is ambiguous, not a
        // signal to abort/retry or claim there was no delivery.
        await owner.setCancelOnFinish()
        let interrupted = await Task {
            await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        }.value
        precondition(interrupted == .finished(.ambiguous))
        signerDrift = true
        let changed = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(changed == .aborted(.invalidEvidence, .contained))
        signerDrift = false
        await owner.setDrift()
        let drift = await issuer.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(drift == .aborted(.invalidEvidence, .quarantined))
        // Exercise the synchronous backend using the real fsynced journal
        // and actual CryptoKit signatures, with a synthetic owner inventory
        // and in-memory signer storage. No signed Keychain assertion here.
        let adapterSession = try EnrollmentReceiptFreshnessSession(requestID: request, serverPublicKey: server,
            clientPublicKey: client, independentlyPinnedSigner: pin)
        let adapterChallenge = await adapterSession.challenge
        let lease = MacPeerMutationLease(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
        let authorizedFrame = MacPeerOwnerRequestFrame.encodeFreshness(requestID: request,
            daemonGeneration: lease.daemonGeneration, rosterEpoch: prior.epoch,
            expectedRevision: prior.revision, serverPublicKey: server, clientPublicKey: client,
            nonce: adapterChallenge.nonce)!
        var adapterDrift = false
        var adapterPin = pin
        var signCalls = 0
        var captureCalls = 0
        func adapter(deadline: ContinuousClock.Instant = ContinuousClock().now.advanced(by: .seconds(5)),
                     corruptSignature: Bool = false, frame: Data? = nil) -> MacFreshnessJournalSignerAdapter {
            MacFreshnessJournalSignerAdapter(journal: journal, lease: lease, challenge: adapterChallenge,
                expectedSigner: pin, authorizedFrame: frame ?? authorizedFrame, deadline: deadline,
                capture: {
                    captureCalls += 1
                    return .init(lease: lease, transactionID: nil,
                        inventory: inventory(server, adapterDrift ? [] : plan.after))
                },
                readSigner: { adapterPin }, sign: { eligible, expected in
                    signCalls += 1
                    let signed = try MacEnrollmentSignerPolicy.signFresh(eligible, expectedSigner: expected,
                        readRecord: { record })
                    if corruptSignature {
                        return MacFreshEnrollmentResponse(grantBytes: signed.grantBytes,
                            grantSignature: Data(repeating: 0, count: 64), receipt: signed.receipt)
                    }
                    return signed
                })
        }
        // A changed byte in any authenticated field, including reserved
        // bytes and the nonce, must fail before inventory or signer I/O.
        for offset in 0..<authorizedFrame.count {
            var changed = authorizedFrame
            changed[offset] ^= 1
            do {
                _ = try adapter(frame: changed).observe()
                preconditionFailure("substituted authorized frame accepted")
            } catch MacFreshnessJournalSignerAdapter.Failure.invalidEvidence {}
        }
        for malformed in [Data(authorizedFrame.dropLast()), authorizedFrame + Data([0])] {
            do {
                _ = try adapter(frame: malformed).observe()
                preconditionFailure("invalid authorized frame length accepted")
            } catch MacFreshnessJournalSignerAdapter.Failure.invalidEvidence {}
        }
        precondition(captureCalls == 0 && signCalls == 0)
        let backend = adapter()
        let initial = try backend.observe()
        let adapterWire = try backend.signAndVerify(initial: initial)
        // The client context comes from the independently authorized plan,
        // not the signed response. Run the actual client SAPF adapter against
        // the Mac journal/signature fixture and fragmented response framing.
        let expected = MacEnrollmentAddressReceipt.Expected(requestID: request,
            transactionID: plan.id, serverPublicKey: server, clientPublicKey: client,
            rosterEpoch: prior.epoch, revision: prior.revision + 1, slot: plan.after[0].slot)
        var length = UInt32(adapterWire.count).bigEndian
        let reader = FragmentedReply(withUnsafeBytes(of: &length) { Data($0) } + adapterWire)
        let adapterVerified = try await adapterSession.verifyAuthorizedStream(expected: expected,
            daemonGeneration: lease.daemonGeneration,
            send: { bytes, _ in precondition(bytes == authorizedFrame) },
            read: { count, _ in await reader.next(count) }, readPersistedPin: { pin })
        precondition(adapterVerified.matches(expected))
        precondition(adapterVerified.requestID == request && signCalls == 1)
        let finalObservation = try backend.observe()
        precondition(finalObservation == initial)
        adapterPin = Data(repeating: 1, count: 32)
        do {
            _ = try backend.signAndVerify(initial: initial)
            preconditionFailure("changed signer reached signing")
        } catch MacFreshnessJournalSignerAdapter.Failure.changedEvidence {}
        adapterPin = pin
        adapterDrift = true
        do {
            _ = try backend.signAndVerify(initial: initial)
            preconditionFailure("changed inventory reached signing")
        } catch MacFreshnessJournalSignerAdapter.Failure.invalidEvidence {}
        adapterDrift = false
        precondition(signCalls == 1)
        do {
            _ = try adapter(deadline: ContinuousClock().now).observe()
            preconditionFailure("expired callback accepted")
        } catch MacFreshnessJournalSignerAdapter.Failure.expired {}
        do {
            _ = try adapter(corruptSignature: true).signAndVerify(initial: initial)
            preconditionFailure("invalid grant signature accepted")
        } catch MacFreshnessJournalSignerAdapter.Failure.invalidSignature {}

        #if OWNER_FFI_SMOKE
        // The linked Rust harness uses a real Darwin socketpair and exact
        // fixture approval. A new client session consumes only socket bytes.
        let ffiSession = try EnrollmentReceiptFreshnessSession(requestID: request, serverPublicKey: server,
            clientPublicKey: client, independentlyPinnedSigner: pin)
        let ffiChallenge = await ffiSession.challenge
        let ffiFrame = MacPeerOwnerRequestFrame.encodeFreshness(requestID: request,
            daemonGeneration: lease.daemonGeneration, rosterEpoch: prior.epoch,
            expectedRevision: prior.revision, serverPublicKey: server, clientPublicKey: client,
            nonce: ffiChallenge.nonce)!
        let ffiAdapter = MacFreshnessJournalSignerAdapter(journal: journal, lease: lease,
            challenge: ffiChallenge, expectedSigner: pin, authorizedFrame: ffiFrame,
            deadline: ContinuousClock().now.advanced(by: .seconds(5)),
            capture: { .init(lease: lease, transactionID: nil,
                inventory: inventory(server, plan.after)) },
            readSigner: { pin }, sign: { eligible, expected in
                try MacEnrollmentSignerPolicy.signFresh(eligible, expectedSigner: expected, readRecord: { record })
            })
        let ffiWire = try runOwnerFFISmoke(adapter: ffiAdapter)
        let ffiVerified = try await ffiSession.verifyWire(ffiWire, readPersistedPin: { pin })
        precondition(ffiVerified.requestID == request)
        // Rejected capture must not yield any public bytes to the client.
        var refusalCaptures = 0
        let refusedAdapter = MacFreshnessJournalSignerAdapter(journal: journal, lease: lease,
            challenge: ffiChallenge, expectedSigner: pin, authorizedFrame: ffiFrame,
            deadline: ContinuousClock().now.advanced(by: .seconds(5)),
            capture: {
                refusalCaptures += 1
                return .init(lease: lease, transactionID: nil, inventory: inventory(server, []))
            },
            readSigner: { pin }, sign: { _, _ in preconditionFailure("invalid inventory signed") })
        do {
            _ = try runOwnerFFISmoke(adapter: refusedAdapter)
            preconditionFailure("invalid inventory delivered")
        } catch OwnerFFISmokeError.refused {}
        precondition(refusalCaptures == 1, "refusal must reach actual Swift inventory callback")
        print("Linked Rust owner / Swift CryptoKit / journal socket smoke passed")
        #endif

        let current = await coordinator.snapshot()
        let revoke = await coordinator.prepare(.revoke(plan.after[0]), expected: current,
            readback: inventory(server, plan.after), terminalWriteFenced: true)!
        let revoked = await coordinator.resolve(id: revoke.id, readback: inventory(server, []), terminalWriteFenced: true)
        precondition(revoked == .committed)
        do {
            _ = try backend.observe()
            preconditionFailure("revoked receipt reached backend")
        } catch MacFreshnessJournalSignerAdapter.Failure.invalidEvidence {}
        let noSign = MacEnrollmentFreshnessIssuer(journal: journal, owner: owner,
            sign: { _, _ in fatalError("revoked receipt reached signing") }, readSigner: { _ in pin })
        let stale = await noSign.issue(intent: intent, challenge: challenge, expectedSigner: pin)
        precondition(stale == .aborted(.invalidEvidence, .quarantined))
        let terminalCounts = await owner.counts()
        precondition(terminalCounts[0] == terminalCounts[2] + terminalCounts[3])
        precondition(terminalCounts[2] == 6 && terminalCounts[3] == 4)
        print("Challenge-bound Mac freshness grant issuance passed")
    }

    static func inventory(_ server: String, _ peers: [MacPeerAddressReservation]) -> MacPeerPublicInventory.Snapshot {
        MacPeerPublicInventory.decode(expectedServerKey: server, publicKeyOutput: Data((server + "\n").utf8),
            peersOutput: Data(peers.map { $0.publicKey + "\n" }.joined().utf8),
            allowedIPsOutput: Data(peers.map { $0.publicKey + "\t" + $0.ipv4CIDR + " " + $0.ipv6CIDR + "\n" }.joined().utf8))!
    }

    private actor FragmentedReply {
        var bytes: Data
        init(_ bytes: Data) { self.bytes = bytes }
        func next(_ maximum: Int) -> Data? {
            guard !bytes.isEmpty else { return nil }
            let count = min(7, maximum, bytes.count)
            let chunk = Data(bytes.prefix(count))
            bytes.removeFirst(count)
            return chunk
        }
    }

    private actor Fixture: MacEnrollmentFreshnessOwner {
        enum Failure: Error { case denied }
        let server: String
        let peers: [MacPeerAddressReservation]
        let authorized: EnrollmentReceiptFreshnessSession.Challenge
        var acquires = 0, captures = 0, finishes = 0, aborts = 0, inLease = 0
        var drift = false
        var active: MacPeerMutationLease?
        var wire: Data?
        var disposition: MacFreshnessFinishDisposition = .delivered
        var cancelOnAcquire = false, cancelOnFinish = false
        init(server: String, peers: [MacPeerAddressReservation], authorized: EnrollmentReceiptFreshnessSession.Challenge) {
            self.server = server; self.peers = peers; self.authorized = authorized
        }
        func setDrift() { drift = true }
        func counts() -> [Int] { [acquires, captures, finishes, aborts] }
        func deliveredWire() -> Data? { wire }
        func setFinish(_ result: MacFreshnessFinishDisposition) { disposition = result }
        func setCancelOnAcquire() { cancelOnAcquire = true }
        func setCancelOnFinish() { cancelOnFinish = true }
        func acquireFreshness(serverPublicKey: String, intent: MacPeerMutationIntent,
                              challenge: EnrollmentReceiptFreshnessSession.Challenge) async throws -> MacPeerMutationLease {
            guard serverPublicKey == server, challenge == authorized else { throw Failure.denied }
            precondition(active == nil)
            acquires += 1; inLease = 0; wire = nil
            let lease = MacPeerMutationLease(id: UUID(), daemonGeneration: UUID(), serverPublicKey: server, intent: intent)
            active = lease
            if cancelOnAcquire {
                cancelOnAcquire = false
                withUnsafeCurrentTask { $0?.cancel() }
            }
            return lease
        }
        func initialInventory(lease: MacPeerMutationLease) async throws -> MacPeerMutationObservation {
            precondition(active == lease)
            captures += 1; inLease += 1
            return .init(lease: lease, transactionID: nil,
                inventory: MacEnrollmentFreshnessIssuerSmoke.inventory(server, drift && inLease > 1 ? [] : peers))
        }
        func finishFreshness(lease: MacPeerMutationLease, finalRecord: MacPeerRosterRecord,
                             finalObservation: MacPeerMutationObservation, expectedSigner: Data,
                             signedPublicResponse: Data) async -> MacFreshnessFinishDisposition {
            precondition(active == lease && finalObservation.lease == lease && inLease == 2)
            precondition(finalRecord.pending == nil && finalRecord.current.peers == peers)
            precondition(finalObservation.inventory.peers == peers && expectedSigner.count == 32)
            precondition(!signedPublicResponse.isEmpty && signedPublicResponse.count <= 8192)
            active = nil
            finishes += 1
            if cancelOnFinish {
                cancelOnFinish = false
                withUnsafeCurrentTask { $0?.cancel() }
                return .ambiguous
            }
            if disposition == .delivered { wire = signedPublicResponse }
            return disposition
        }
        func abortFreshness(lease: MacPeerMutationLease) async -> MacFreshnessAbortDisposition {
            precondition(active == lease)
            active = nil
            aborts += 1
            return drift ? .quarantined : .contained
        }
    }
}
