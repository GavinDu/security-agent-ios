import Foundation
import NetworkExtension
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

    private func commitment() -> Policy.TerminalCommitment {
        .init(dispatchID: UUID(), commitID: UUID(),
            observationDigest: Data(SHA256.hash(data: Data("exact terminal observation".utf8))))
    }

    func testTerminalProofBindsExactGrantAndIndependentCommitment() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, lease = UUID(), e = expected()
        let session = try Policy.ClientSession(expected: e, generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context
        let bytes = try wire(context, signer: signer, exporter: exporter, lease: lease)
        let grant = try await session.verify(bytes, readPersistedPin: { pin })
        let observation = commitment()
        let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
            expectedLease: lease, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        let ack = try await session.terminalAcknowledgment(expected: observation,
            readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
        try await verifier.verify(ack, expected: observation,
            readExpectedCommitment: { observation }, verifyOwner: {})
        do {
            _ = try await session.terminalAcknowledgment(expected: observation,
                readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
            XCTFail("terminal proof replayed by client")
        } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        do {
            try await verifier.verify(ack, expected: observation,
                readExpectedCommitment: { observation }, verifyOwner: {})
            XCTFail("terminal proof replayed by owner")
        } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
    }

    func testTerminalProofRejectsOtherGrantCommitmentAndMalformedWire() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, e = expected()
        let session = try Policy.ClientSession(expected: e, generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context, lease = UUID()
        let bytes = try wire(context, signer: signer, exporter: exporter, lease: lease)
        let grant = try await session.verify(bytes, readPersistedPin: { pin })
        let observation = commitment()
        let ack = try await session.terminalAcknowledgment(expected: observation,
            readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
        let otherLease = UUID()
        let otherGrant = try wire(context, signer: signer, exporter: exporter, lease: otherLease)
        for mode in 0..<4 {
            let verifier = try Policy.TerminalVerifier(context: context,
                exactIssuedGrant: mode == 0 ? otherGrant : bytes,
                expectedLease: mode == 0 ? otherLease : lease,
                expectedChallenge: grant.serverChallenge,
                authenticatedExporter: exporter, ownerDeadline: grant.deadline)
            let other = Policy.TerminalCommitment(dispatchID: observation.dispatchID,
                commitID: mode == 1 ? UUID() : observation.commitID,
                observationDigest: mode == 2 ? Data(repeating: 1, count: 32) : observation.observationDigest)
            do {
                try await verifier.verify(mode == 3 ? ack + Data([0]) : ack,
                    expected: other, readExpectedCommitment: { other }, verifyOwner: {})
                XCTFail("accepted substituted terminal proof")
            } catch { XCTAssertEqual(error as? Policy.Failure, .invalidTerminal) }
            do {
                try await verifier.verify(ack, expected: observation,
                    readExpectedCommitment: { observation }, verifyOwner: {})
                XCTFail("retried failed verifier")
            } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        }
    }

    func testTerminalProofRefusesDriftAndExpiryAndPreGrantUse() async throws {
        final class Clock: @unchecked Sendable { var value = ContinuousClock().now }
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = commitment()
        let clock = Clock()
        for mode in 0..<4 {
            let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
                independentlyPinnedSigner: pin, authenticatedExporter: exporter, now: { clock.value })
            if mode != 0 {
                let context = await session.context
                let bytes = try wire(context, signer: signer, exporter: exporter, lifetime: 100)
                _ = try await session.verify(bytes, readPersistedPin: { pin })
            }
            if mode == 3 { clock.value = clock.value.advanced(by: .milliseconds(101)) }
            let changed = commitment()
            var reads = 0
            do {
                _ = try await session.terminalAcknowledgment(expected: observation,
                    readCommitment: {
                        reads += 1
                        return mode == 1 && reads == 2 ? changed : observation
                    }, readPersistedPin: { mode == 2 ? Data(repeating: 1, count: 32) : pin }, verifyOwner: {})
                XCTFail("accepted unverified/changed/expired evidence")
            } catch {
                XCTAssertEqual(error as? Policy.Failure,
                    mode == 0 ? .spent : mode == 1 ? .changedCommitment : mode == 2 ? .pinChanged : .expired)
            }
            do {
                _ = try await session.terminalAcknowledgment(expected: observation,
                    readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
                XCTFail("retried failed terminal proof")
            } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        }
    }


    func testTerminalOwnerDriftExpiryAndWrongExporter() async throws {
        final class Clock: @unchecked Sendable { var value = ContinuousClock().now }
        let clock = Clock(), signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = commitment()
        let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter, now: { clock.value })
        let context = await session.context, lease = UUID()
        let bytes = try wire(context, signer: signer, exporter: exporter, lease: lease)
        let grant = try await session.verify(bytes, readPersistedPin: { pin })
        let ack = try await session.terminalAcknowledgment(expected: observation,
            readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
        XCTAssertThrowsError(try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
            expectedLease: lease, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: SymmetricKey(size: .bits256), ownerDeadline: grant.deadline,
            now: { clock.value }))
        enum OwnerLost: Error { case lost }
        for mode in 0..<3 {
            let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
                expectedLease: lease, expectedChallenge: grant.serverChallenge,
                authenticatedExporter: exporter, ownerDeadline: grant.deadline, now: { clock.value })
            let changed = commitment()
            var reads = 0, checks = 0
            do {
                try await verifier.verify(ack, expected: observation, readExpectedCommitment: {
                    reads += 1
                    return mode == 0 && reads == 2 ? changed : observation
                }, verifyOwner: {
                    checks += 1
                    if mode == 1 && checks == 2 { throw OwnerLost.lost }
                    if mode == 2 && checks == 3 { clock.value = grant.deadline }
                })
                XCTFail("settled after owner/commitment drift or expiry")
            } catch {
                if mode == 1 { XCTAssertTrue(error is OwnerLost) }
                else { XCTAssertEqual(error as? Policy.Failure, mode == 0 ? .changedCommitment : .expired) }
            }
            do {
                try await verifier.verify(ack, expected: observation,
                    readExpectedCommitment: { observation }, verifyOwner: {})
                XCTFail("retried spent verifier")
            } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        }
    }

    func testDuplicateGrantInvalidatesPendingTerminalAuthority() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation
        let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context
        let bytes = try wire(context, signer: signer, exporter: exporter)
        _ = try await session.verify(bytes, readPersistedPin: { pin })
        do { _ = try await session.verify(bytes, readPersistedPin: { pin }); XCTFail("grant replay") }
        catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        let observation = commitment()
        do {
            _ = try await session.terminalAcknowledgment(expected: observation,
                readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
            XCTFail("terminal authority survived duplicate grant")
        } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
    }


    private func recoveredObservation() throws -> EnrollmentTerminalObservationPolicy.VerifiedObservation {
        let dispatch = UUID(), commit = UUID(), bytes = Data([1, 2, 3])
        var record: Data?
        try EnrollmentTerminalObservationPolicy.reserve(dispatchID: dispatch, commitID: commit,
            verifyOwner: {}, readCandidateCommit: { bytes }, readRecord: { record },
            insertIfAbsent: { record = $0; return .inserted })
        return try EnrollmentTerminalObservationPolicy.recover(dispatchID: dispatch, commitID: commit,
            verifyOwner: {}, readCandidateCommit: { bytes }, readRecord: { record })
    }

    @MainActor
    func testTransferredTerminalProofWaitsForCustodyCompletion() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = try recoveredObservation()
        let commitment = Policy.TerminalCommitment(dispatchID: observation.dispatchID, commitID: observation.commitID,
            observationDigest: observation.observationDigest)
        let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context, lease = UUID()
        let grantBytes = try wire(context, signer: signer, exporter: exporter, lease: lease)
        let grant = try await session.verify(grantBytes, readPersistedPin: { pin })
        let preparation = try await session.transferTerminalPreparation(expected: commitment)
        try preparation.prepare(observation: observation, readPersistedPin: { pin }, verifyOwner: {})
        var result: Result<Data, Error>?
        EnrollmentTerminalCallbackOwner.completeProof(preparation: preparation, result: .success(()),
            verifyOwner: {}, completed: { result = $0 })
        let proof = try XCTUnwrap(result).get()
        let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: grantBytes,
            expectedLease: lease, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        try await verifier.verify(proof, expected: commitment, readExpectedCommitment: { commitment }, verifyOwner: {})
        XCTAssertThrowsError(try preparation.takePrepared())
        do { _ = try await session.transferTerminalPreparation(expected: commitment); XCTFail("transfer replay") }
        catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
    }

    @MainActor
    func testTransferredProofDiscardedOnFailureAbandonOrWrongObservation() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = try recoveredObservation()
        let commitment = Policy.TerminalCommitment(dispatchID: observation.dispatchID, commitID: observation.commitID,
            observationDigest: observation.observationDigest)
        for mode in 0..<5 {
            let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
                independentlyPinnedSigner: pin, authenticatedExporter: exporter)
            let context = await session.context
            let grantBytes = try wire(context, signer: signer, exporter: exporter)
            _ = try await session.verify(grantBytes, readPersistedPin: { pin })
            let preparation = try await session.transferTerminalPreparation(expected: commitment)
            if mode == 0 {
                XCTAssertThrowsError(try preparation.prepare(observation: try recoveredObservation(),
                    readPersistedPin: { pin }, verifyOwner: {}))
            } else if mode == 1 {
                XCTAssertThrowsError(try preparation.prepare(observation: observation,
                    readPersistedPin: { Data(repeating: 1, count: 32) }, verifyOwner: {}))
            } else {
                try preparation.prepare(observation: observation, readPersistedPin: { pin }, verifyOwner: {})
                if mode == 2 { await session.abandon() }
                if mode == 3 {
                    do { _ = try await session.verify(grantBytes, readPersistedPin: { pin }); XCTFail("duplicate grant") }
                    catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
                }
            }
            var result: Result<Data, Error>?
            EnrollmentTerminalCallbackOwner.completeProof(preparation: preparation,
                result: mode == 4 ? .failure(CancellationError()) : .success(()),
                verifyOwner: {}, completed: { result = $0 })
            XCTAssertThrowsError(try XCTUnwrap(result).get())
            XCTAssertThrowsError(try preparation.takePrepared())
        }
    }


    @MainActor
    func testCallbackOwnerReleasesProofOnlyAfterSuccessfulPostReadback() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = try recoveredObservation()
        let commitment = Policy.TerminalCommitment(dispatchID: observation.dispatchID, commitID: observation.commitID,
            observationDigest: observation.observationDigest)
        enum Drift: Error { case postRead }
        for failPostRead in [false, true] {
            let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
                independentlyPinnedSigner: pin, authenticatedExporter: exporter)
            let context = await session.context
            let grantBytes = try wire(context, signer: signer, exporter: exporter)
            let grant = try await session.verify(grantBytes, readPersistedPin: { pin })
            let preparation = try await session.transferTerminalPreparation(expected: commitment)
            var io = NativeVPNOperations()
            let manager = NETunnelProviderManager()
            let protocolConfig = NETunnelProviderProtocol()
            protocolConfig.providerBundleIdentifier = AgentConstants.tunnelBundleID
            manager.protocolConfiguration = protocolConfig
            io.readStatus = { _ in .disconnected }
            io.schedule = { _, _ in }
            io.loadAll = { $0([manager], nil) }
            var postRead = false
            let owner = EnrollmentTerminalCallbackOwner(io: io)
            let result: Result<Data, Error> = await withCheckedContinuation { continuation in
                owner.runProof(preparation: preparation, makeSession: {
                    .init(inspect: { read, inspect in
                        XCTAssertNotNil(try read())
                        try inspect(observation)
                        if failPostRead { throw Drift.postRead }
                        XCTAssertNotNil(try read())
                        postRead = true
                    })
                }, readPersistedPin: { pin }, verifyOwner: {}, completed: { result in
                    if case .success = result { XCTAssertTrue(postRead) }
                    continuation.resume(returning: result)
                })
            }
            if failPostRead {
                XCTAssertThrowsError(try result.get()) { XCTAssertTrue($0 is Drift) }
            } else {
                let proof = try result.get()
                let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: grantBytes,
                    expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
                    authenticatedExporter: exporter, ownerDeadline: grant.deadline)
                try await verifier.verify(proof, expected: commitment, readExpectedCommitment: { commitment }, verifyOwner: {})
            }
            XCTAssertThrowsError(try preparation.takePrepared())
        }
    }


    func testSignedSettlementBindsExactTerminalAndDurableRequestRecord() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = commitment()
        let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
            independentlyPinnedSigner: pin, authenticatedExporter: exporter)
        let context = await session.context
        let bytes = try wire(context, signer: signer, exporter: exporter)
        let grant = try await session.verify(bytes, readPersistedPin: { pin })
        let ack = try await session.terminalAcknowledgment(expected: observation,
            readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
        let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
            expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        var records: [UUID: Data] = [:], inserts = 0
        let settlement = try await verifier.verifyAndSettle(ack, expected: observation,
            readExpectedCommitment: { observation }, signingKey: signer, readPersistedSigner: { pin },
            verifyOwner: {}, readRecord: { records[$0] }, insertIfAbsent: { id, record in
                XCTAssertEqual(id, context.expected.requestID)
                XCTAssertNil(records[id])
                records[id] = record; inserts += 1; return .inserted
            })
        let verified = try Policy.verifySettlement(settlement, grant: grant, exactAcknowledgment: ack,
            expected: observation, readPersistedPin: { pin }, verifyOwner: {})
        XCTAssertEqual(verified.requestID, context.expected.requestID)
        XCTAssertEqual(verified.leaseID, grant.leaseID)
        XCTAssertEqual(verified.recordDigest, Data(SHA256.hash(data: try XCTUnwrap(records[verified.requestID]))))
        XCTAssertEqual(inserts, 1)
        XCTAssertThrowsError(try Policy.verifySettlement(settlement + Data([0]), grant: grant,
            exactAcknowledgment: ack, expected: observation, readPersistedPin: { pin }, verifyOwner: {}))
        XCTAssertThrowsError(try Policy.verifySettlement(settlement, grant: grant,
            exactAcknowledgment: ack + Data([0]), expected: observation, readPersistedPin: { pin }, verifyOwner: {}))
        XCTAssertThrowsError(try Policy.verifySettlement(settlement, grant: grant,
            exactAcknowledgment: ack, expected: commitment(), readPersistedPin: { pin }, verifyOwner: {}))
        XCTAssertThrowsError(try Policy.verifySettlement(settlement, grant: grant,
            exactAcknowledgment: ack, expected: observation, readPersistedPin: { Data(repeating: 1, count: 32) }, verifyOwner: {}))
        // Reconstructing an actor cannot replay a durably recorded request.
        let restarted = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
            expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
            authenticatedExporter: exporter, ownerDeadline: grant.deadline)
        do {
            _ = try await restarted.verifyAndSettle(ack, expected: observation,
                readExpectedCommitment: { observation }, signingKey: signer, readPersistedSigner: { pin },
                verifyOwner: {}, readRecord: { records[$0] }, insertIfAbsent: { _, _ in
                    XCTFail("replayed durable insertion"); return .alreadyExists
                })
            XCTFail("reissued settlement")
        } catch { XCTAssertEqual(error as? Policy.Failure, .alreadySettled) }
        XCTAssertEqual(inserts, 1)
    }

    func testSettlementFailsClosedOnInterruptedInsertDriftAndSignerChange() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = commitment()
        enum Interrupted: Error { case write }
        for mode in 0..<4 {
            let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
                independentlyPinnedSigner: pin, authenticatedExporter: exporter)
            let context = await session.context
            let bytes = try wire(context, signer: signer, exporter: exporter)
            let grant = try await session.verify(bytes, readPersistedPin: { pin })
            let ack = try await session.terminalAcknowledgment(expected: observation,
                readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
            let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
                expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
                authenticatedExporter: exporter, ownerDeadline: grant.deadline)
            var record: Data?, writes = 0
            do {
                _ = try await verifier.verifyAndSettle(ack, expected: observation,
                    readExpectedCommitment: { observation }, signingKey: signer, readPersistedSigner: {
                        mode == 3 ? Data(repeating: 1, count: 32) : pin
                    }, verifyOwner: {}, readRecord: { _ in record }, insertIfAbsent: { _, bytes in
                        writes += 1
                        record = mode == 1 ? Data([0]) : bytes
                        if mode == 0 { throw Interrupted.write }
                        return mode == 2 ? .alreadyExists : .inserted
                    })
                XCTFail("settled uncertain/changed insertion")
            } catch {
                if mode == 0 { XCTAssertTrue(error is Interrupted) }
                else { XCTAssertEqual(error as? Policy.Failure, mode == 1 ? .changedSettlement : mode == 2 ? .alreadySettled : .pinChanged) }
            }
            XCTAssertEqual(writes, mode == 3 ? 0 : 1)
            do {
                _ = try await verifier.verifyAndSettle(ack, expected: observation,
                    readExpectedCommitment: { observation }, signingKey: signer, readPersistedSigner: { pin },
                    verifyOwner: {}, readRecord: { _ in record }, insertIfAbsent: { _, _ in
                        XCTFail("spent verifier retried"); return .alreadyExists
                    })
                XCTFail("spent verifier reused")
            } catch { XCTAssertEqual(error as? Policy.Failure, .spent) }
        }
    }


    private final class SettlementStreamFixture: @unchecked Sendable {
        private let lock = NSLock()
        private var bytes: Data
        init(grant: Data, settlement: Data) {
            func frame(_ magic: String, _ payload: Data) -> Data {
                var result = Data(magic.utf8)
                let length = UInt32(payload.count)
                for shift in stride(from: 24, through: 0, by: -8) {
                    result.append(UInt8(truncatingIfNeeded: length >> shift))
                }
                return result + payload
            }
            bytes = frame("SACG", grant) + frame("SACS", settlement)
        }
        func next(_ maximum: Int) -> EnrollmentBoundedConnection.Chunk {
            lock.lock(); defer { lock.unlock() }
            if bytes.isEmpty { return .init(data: nil, eof: true) }
            let count = min(maximum, bytes.count)
            let chunk = Data(bytes.prefix(count))
            bytes.removeFirst(count)
            return .init(data: chunk, eof: false)
        }
    }

    func testSameStreamSignedSettlementRejectsSubstitutedGrantOrAcknowledgment() async throws {
        let signer = Curve25519.Signing.PrivateKey(), exporter = SymmetricKey(size: .bits256)
        let pin = signer.publicKey.rawRepresentation, observation = commitment()
        for mode in 0..<4 {
            let session = try Policy.ClientSession(expected: expected(), generation: UUID(),
                independentlyPinnedSigner: pin, authenticatedExporter: exporter)
            let context = await session.context
            let bytes = try wire(context, signer: signer, exporter: exporter)
            let grant = try await session.verify(bytes, readPersistedPin: { pin })
            let acknowledgment = try await session.terminalAcknowledgment(expected: observation,
                readCommitment: { observation }, readPersistedPin: { pin }, verifyOwner: {})
            let verifier = try Policy.TerminalVerifier(context: context, exactIssuedGrant: bytes,
                expectedLease: grant.leaseID, expectedChallenge: grant.serverChallenge,
                authenticatedExporter: exporter, ownerDeadline: grant.deadline)
            var record: Data?
            let settlement = try await verifier.verifyAndSettle(acknowledgment, expected: observation,
                readExpectedCommitment: { observation }, signingKey: signer, readPersistedSigner: { pin },
                verifyOwner: {}, readRecord: { _ in record }, insertIfAbsent: { _, bytes in
                    record = bytes; return .inserted
                })
            let other = try wire(context, signer: signer, exporter: exporter)
            let sent = mode == 2 ? acknowledgment + Data([0]) : acknowledgment
            let script = SettlementStreamFixture(grant: mode == 1 ? other : bytes, settlement: settlement)
            let connection = EnrollmentBoundedConnection(send: { _, done in done(.success(())) },
                read: { maximum, done in done(.success(script.next(maximum))) }, close: {},
                finalSend: { frame, done in
                    if mode == 1 || mode == 3 { XCTFail("sent after wrong grant or pin") }
                    XCTAssertEqual(Data(frame.dropFirst(8)), sent)
                    done(.success(()))
                })
            _ = try await connection.receiveContinuationGrant(context.requestFrame(), deadline: grant.deadline)
            do {
                let result = try await connection.receiveVerifiedContinuationSettlement(sent, grant: grant,
                    expected: observation, readPersistedPin: { mode == 3 ? Data([0]) : pin }, verifyOwner: {})
                XCTAssertEqual(mode, 0)
                XCTAssertEqual(result.requestID, context.expected.requestID)
            } catch {
                XCTAssertNotEqual(mode, 0, "valid receipt rejected: \(error)")
            }
            do {
                _ = try await connection.receiveVerifiedContinuationSettlement(sent, grant: grant,
                    expected: observation, readPersistedPin: { pin }, verifyOwner: {})
                XCTFail("same stream reused")
            } catch EnrollmentBoundedConnection.Failure.wrongPhase {}
        }
    }

}
