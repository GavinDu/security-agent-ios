import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class EnrollmentReceiptFreshnessTests: XCTestCase {
    private let server = Data(repeating: 42, count: 32).base64EncodedString()
    private let client = Data(repeating: 7, count: 32).base64EncodedString()
    private let signer = Curve25519.Signing.PrivateKey()
    private var pin: Data { signer.publicKey.rawRepresentation }

    private struct Response {
        let grant: Data
        let grantSignature: Data
        let receipt: Data
        let receiptSignature: Data
    }

    private func response(_ challenge: EnrollmentReceiptFreshnessSession.Challenge,
                          nonce: Data? = nil, receiptSlot: UInt8 = 2) throws -> Response {
        let tx = UUID(), epoch = UUID()
        let grant = EnrollmentFreshnessGrant(version: 1, nonce: nonce ?? challenge.nonce,
            requestID: challenge.requestID, transactionID: tx, serverPublicKey: challenge.serverPublicKey,
            clientPublicKey: challenge.clientPublicKey, rosterEpoch: epoch, revision: 1, slot: 2)
        let bytes = try XCTUnwrap(grant.canonicalBytes())
        let receipt = try JSONSerialization.data(withJSONObject: [
            "version": 1, "kind": "enrollment-committed", "requestID": challenge.requestID.uuidString,
            "transactionID": tx.uuidString, "serverPublicKey": challenge.serverPublicKey,
            "clientPublicKey": challenge.clientPublicKey, "rosterEpoch": epoch.uuidString,
            "revision": 1, "slot": Int(receiptSlot)
        ], options: [.sortedKeys])
        return Response(grant: bytes, grantSignature: try signer.signature(for: EnrollmentFreshnessGrant.signingMessage(bytes)),
            receipt: receipt, receiptSignature: try signer.signature(for: VerifiedEnrollmentReceiptPolicy.signingMessage(receiptBytes: receipt)))
    }

    private func session(request: UUID = UUID(),
        now: @escaping () -> ContinuousClock.Instant = { ContinuousClock().now }) throws -> EnrollmentReceiptFreshnessSession {
        try .init(requestID: request, serverPublicKey: server, clientPublicKey: client,
                  independentlyPinnedSigner: pin, now: now)
    }

    private func verify(_ session: EnrollmentReceiptFreshnessSession, _ response: Response,
                        readPin: (() throws -> Data)? = nil) async throws -> VerifiedEnrollmentReceiptPolicy.Verified {
        try await session.verify(grantBytes: response.grant, grantSignature: response.grantSignature,
            receiptBytes: response.receipt, receiptSignature: response.receiptSignature,
            readPersistedPin: readPin ?? { self.pin })
    }

    func testValidGrantIsOneShotAndNewSessionRejectsOldNonce() async throws {
        let request = UUID()
        let first = try session(request: request)
        let challenge = await first.challenge
        let signed = try response(challenge)
        let verified = try await verify(first, signed)
        XCTAssertEqual(verified.requestID, request)
        do { _ = try await verify(first, signed); XCTFail("replayed session") }
        catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .spent) }
        let second = try session(request: request)
        do { _ = try await verify(second, signed); XCTFail("old nonce") }
        catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .wrongGrant) }
    }

    func testInvalidGrantConsumesAttemptAndMismatchedReceiptRefused() async throws {
        let first = try session()
        let challenge = await first.challenge
        let good = try response(challenge)
        let invalid = Response(grant: good.grant, grantSignature: good.receiptSignature,
                               receipt: good.receipt, receiptSignature: good.receiptSignature)
        do { _ = try await verify(first, invalid); XCTFail("cross-domain signature") }
        catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .invalidSignature) }
        do { _ = try await verify(first, good); XCTFail("invalid attempt retried") }
        catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .spent) }
        let second = try session()
        let wrongReceipt = try response(await second.challenge, receiptSlot: 3)
        do { _ = try await verify(second, wrongReceipt); XCTFail("different signed slot") }
        catch { XCTAssertEqual(error as? VerifiedEnrollmentReceiptPolicy.ClaimError, .wrongContext) }
    }

    func testExpiryAndChangedPinRejectEvenValidSignatures() async throws {
        var clock = ContinuousClock().now
        let first = try session(now: { clock })
        let signed = try response(await first.challenge)
        clock = clock.advanced(by: .seconds(30))
        do { _ = try await verify(first, signed); XCTFail("expired") }
        catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .expired) }
        let second = try session()
        let other = try response(await second.challenge)
        var reads = 0
        do {
            _ = try await verify(second, other, readPin: {
                reads += 1
                return reads == 1 ? self.pin : Data(repeating: 1, count: 32)
            })
            XCTFail("pin changed")
        } catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .pinChanged) }
        let third = try session(now: { clock })
        let last = try response(await third.challenge)
        do {
            _ = try await verify(third, last, readPin: {
                clock = clock.advanced(by: .seconds(20))
                return self.pin
            })
            XCTFail("expired during verification")
        } catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .expired) }
    }

    func testMalformedGrantAndOversizeFailBeforePinRead() async throws {
        for oversized in [false, true] {
            let first = try session()
            let signed = try response(await first.challenge)
            let bytes = oversized ? Data(repeating: 0, count: 2049) : Data(" ".utf8) + signed.grant
            do {
                _ = try await verify(first, Response(grant: bytes, grantSignature: signed.grantSignature,
                    receipt: signed.receipt, receiptSignature: signed.receiptSignature), readPin: {
                        XCTFail("invalid grant reached pin lookup"); return self.pin
                    })
                XCTFail("invalid grant")
            } catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .wrongGrant) }
        }
    }

    func testBoundedWireRoundTripAndMalformedConsumesChallenge() async throws {
        let first = try session()
        let good = try response(await first.challenge)
        let wire = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: good.grant,
            grantSignature: good.grantSignature, receiptBytes: good.receipt,
            receiptSignature: good.receiptSignature).canonicalBytes())
        let verified = try await first.verifyWire(wire, readPersistedPin: { self.pin })
        XCTAssertEqual(verified.serverPublicKey, server)
        for mode in 0..<5 {
            let next = try session()
            let signed = try response(await next.challenge)
            let canonical = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: signed.grant,
                grantSignature: signed.grantSignature, receiptBytes: signed.receipt,
                receiptSignature: signed.receiptSignature).canonicalBytes())
            var bad = canonical
            switch mode {
            case 0: bad = Data(repeating: 0, count: 8193)
            case 1: bad = Data(canonical.dropLast())
            case 2: bad = Data(" ".utf8) + canonical
            case 3:
                var object = try XCTUnwrap(JSONSerialization.jsonObject(with: canonical) as? [String: Any])
                object["signingPublicKey"] = pin.base64EncodedString()
                bad = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            default:
                bad = Data(("{\"version\":1," + String(decoding: canonical.dropFirst(), as: UTF8.self)).utf8)
            }
            do {
                _ = try await next.verifyWire(bad, readPersistedPin: {
                    XCTFail("malformed wire reached pin lookup"); return self.pin
                })
                XCTFail("malformed response accepted")
            } catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .wrongGrant) }
            do { _ = try await next.verifyWire(canonical, readPersistedPin: { self.pin }); XCTFail("retry") }
            catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .spent) }
        }
    }

    func testWireRejectsMixedSignedTransactionAndShortSignature() async throws {
        let next = try session()
        let challenge = await next.challenge
        let a = try response(challenge)
        let b = try response(challenge)
        XCTAssertNil(EnrollmentFreshnessResponseWire(grantBytes: a.grant,
            grantSignature: Data(a.grantSignature.dropLast()), receiptBytes: a.receipt,
            receiptSignature: a.receiptSignature).canonicalBytes())
        let mixed = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: a.grant,
            grantSignature: a.grantSignature, receiptBytes: b.receipt,
            receiptSignature: b.receiptSignature).canonicalBytes())
        do { _ = try await next.verifyWire(mixed, readPersistedPin: { self.pin }); XCTFail("mixed transaction") }
        catch { XCTAssertEqual(error as? VerifiedEnrollmentReceiptPolicy.ClaimError, .wrongContext) }
    }

    func testLocalReplyLengthAndOneShotVerification() async throws {
        for mode in 0..<5 {
            let next = try session()
            let good = try response(await next.challenge)
            let wire = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: good.grant,
                grantSignature: good.grantSignature, receiptBytes: good.receipt,
                receiptSignature: good.receiptSignature).canonicalBytes())
            let count = UInt32(wire.count)
            var frame = Data([UInt8(truncatingIfNeeded: count >> 24), UInt8(truncatingIfNeeded: count >> 16),
                UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]) + wire
            switch mode {
            case 0:
                let verified = try await next.verifyLocalReply(frame, readPersistedPin: { self.pin })
                XCTAssertEqual(verified.serverPublicKey, server)
            default:
                switch mode {
                case 1: frame = Data(frame.dropLast())
                case 2: frame.append(0)
                case 3: frame[0] = 255
                default: frame = Data([0, 0, 0, 0])
                }
                do {
                    _ = try await next.verifyLocalReply(frame, readPersistedPin: {
                        XCTFail("bad frame reached pin"); return self.pin
                    })
                    XCTFail("bad frame accepted")
                } catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .wrongGrant) }
            }
            do { _ = try await next.verifyLocalReply(frame, readPersistedPin: { self.pin }); XCTFail("replay") }
            catch { XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, .spent) }
        }
    }

    private actor ChunkReader {
        var bytes: Data
        let fragment: Int
        var requested: [Int] = []
        var deadlines: [ContinuousClock.Instant] = []
        init(_ bytes: Data, fragment: Int = 3) { self.bytes = bytes; self.fragment = fragment }
        func read(_ maximum: Int, _ deadline: ContinuousClock.Instant) -> Data? {
            requested.append(maximum)
            deadlines.append(deadline)
            guard !bytes.isEmpty else { return nil }
            let count = min(maximum, fragment, bytes.count)
            let result = Data(bytes.prefix(count))
            bytes.removeFirst(count)
            return result
        }
        func observations() -> ([Int], [ContinuousClock.Instant]) { (requested, deadlines) }
    }

    private func streamFrame(_ challenge: EnrollmentReceiptFreshnessSession.Challenge) throws -> Data {
        let signed = try response(challenge)
        let payload = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: signed.grant,
            grantSignature: signed.grantSignature, receiptBytes: signed.receipt,
            receiptSignature: signed.receiptSignature).canonicalBytes())
        var length = UInt32(payload.count).bigEndian
        return withUnsafeBytes(of: &length) { Data($0) } + payload
    }

    func testStreamExactFragmentedFrameAndEOF() async throws {
        let attempt = try session()
        let challenge = await attempt.challenge
        let reader = try ChunkReader(streamFrame(challenge))
        let verified = try await attempt.verifyStream(send: { actual, _ in
            XCTAssertEqual(actual, challenge)
        }, read: { count, deadline in await reader.read(count, deadline) }, readPersistedPin: { self.pin })
        XCTAssertEqual(verified.requestID, challenge.requestID)
        let (requests, deadlines) = await reader.observations()
        XCTAssertEqual(requests.first, 4)
        XCTAssertEqual(requests.last, 1)
        XCTAssertTrue(requests.allSatisfy { (1...8192).contains($0) })
        XCTAssertTrue(deadlines.allSatisfy { $0 == deadlines.first })
        do {
            _ = try await attempt.verifyStream(send: { _, _ in XCTFail("replayed send") },
                read: { _, _ in nil }, readPersistedPin: { self.pin })
            XCTFail("replayed")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
    }

    func testStreamRejectsOversizeTruncationTrailingAndEmptyRead() async throws {
        for mode in 0..<5 {
            let attempt = try session()
            var bytes = try streamFrame(await attempt.challenge)
            switch mode {
            case 0: bytes = Data([0, 0, 32, 1]) // 8193
            case 1: bytes = Data(bytes.dropLast())
            case 2: bytes.append(0)
            case 3: bytes = Data([0, 0, 0, 0])
            default: break
            }
            let reader = ChunkReader(bytes)
            do {
                _ = try await attempt.verifyStream(send: { _, _ in },
                    read: { count, deadline in
                        if mode == 4 { return Data() }
                        return await reader.read(count, deadline)
                    }, readPersistedPin: { XCTFail("invalid stream reached pin"); return self.pin })
                XCTFail("invalid stream")
            } catch EnrollmentReceiptFreshnessSession.Failure.wrongGrant {}
            do {
                _ = try await attempt.verifyStream(send: { _, _ in XCTFail("retry sent") },
                    read: { _, _ in nil }, readPersistedPin: { self.pin })
                XCTFail("retry accepted")
            } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
        }
    }

    func testStreamSendFailureConsumesBeforeRead() async throws {
        let attempt = try session()
        enum TransportFailure: Error { case unavailable }
        do {
            _ = try await attempt.verifyStream(send: { _, _ in throw TransportFailure.unavailable },
                read: { _, _ in XCTFail("read after send failure"); return nil }, readPersistedPin: { self.pin })
            XCTFail("send failure accepted")
        } catch TransportFailure.unavailable {}
        do {
            _ = try await attempt.verifyStream(send: { _, _ in XCTFail("retry sent") },
                read: { _, _ in nil }, readPersistedPin: { self.pin })
            XCTFail("retry accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
    }


    func testStreamRejectsOverReturningReaderAndExpiredAttempt() async throws {
        let first = try session()
        do {
            _ = try await first.verifyStream(send: { _, _ in },
                read: { count, _ in Data(repeating: 1, count: count + 1) },
                readPersistedPin: { XCTFail("over-return reached pin"); return self.pin })
            XCTFail("over-return accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.wrongGrant {}
        // A past injected clock fails before any transport action.
        let now = ContinuousClock().now
        var reads = 0
        let expired = try session(now: {
            reads += 1
            return reads == 1 ? now : now.advanced(by: .seconds(31))
        })
        do {
            _ = try await expired.verifyStream(send: { _, _ in XCTFail("expired sent") },
                read: { _, _ in XCTFail("expired read"); return nil }, readPersistedPin: { self.pin })
            XCTFail("expired accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.expired {}
    }


    func testAbandonedAttemptNeverSendsOrVerifies() async throws {
        let attempt = try session()
        await attempt.abandon()
        await attempt.abandon()
        do {
            _ = try await attempt.verifyStream(send: { _, _ in XCTFail("abandoned send") },
                read: { _, _ in XCTFail("abandoned read"); return nil },
                readPersistedPin: { XCTFail("abandoned pin read"); return self.pin })
            XCTFail("abandoned attempt accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
        let signed = try response(await attempt.challenge)
        do {
            _ = try await verify(attempt, signed)
            XCTFail("abandonment bypassed by direct verifier")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
    }

    func testAbandonmentDuringSuspendedSendRejectsBeforeRead() async throws {
        let attempt = try session()
        do {
            _ = try await attempt.verifyStream(send: { _, _ in
                await attempt.abandon()
            }, read: { _, _ in XCTFail("read after abandon"); return nil },
                readPersistedPin: { XCTFail("pin read after abandon"); return self.pin })
            XCTFail("abandoned send accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
    }

    func testAbandonmentDuringReadAndEOFRejectsOtherwiseValidFrame() async throws {
        for abandonAtEOF in [false, true] {
            let attempt = try session()
            let reader = try ChunkReader(streamFrame(await attempt.challenge))
            do {
                _ = try await attempt.verifyStream(send: { _, _ in }, read: { count, deadline in
                    let chunk = await reader.read(count, deadline)
                    if !abandonAtEOF || chunk == nil {
                        await attempt.abandon()
                    }
                    return chunk
                }, readPersistedPin: {
                    XCTFail("abandoned frame reached pin lookup")
                    return self.pin
                })
                XCTFail("abandoned frame accepted")
            } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
            do {
                _ = try await attempt.verifyStream(send: { _, _ in XCTFail("retry sent") },
                    read: { _, _ in nil }, readPersistedPin: { self.pin })
                XCTFail("abandoned stream retried")
            } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
        }
    }

    private func authorizedFixture(_ challenge: EnrollmentReceiptFreshnessSession.Challenge)
        throws -> (MacEnrollmentAddressReceipt.Expected, Data) {
        let signed = try response(challenge)
        // Fixture alone derives expected context from the synthetic receipt.
        // Production must obtain it independently from the trusted owner.
        let receipt = try XCTUnwrap(MacEnrollmentAddressReceipt.decodeUntrusted(signed.receipt))
        let payload = try XCTUnwrap(EnrollmentFreshnessResponseWire(grantBytes: signed.grant,
            grantSignature: signed.grantSignature, receiptBytes: signed.receipt,
            receiptSignature: signed.receiptSignature).canonicalBytes())
        var length = UInt32(payload.count).bigEndian
        return (MacSignedEnrollmentReceipt.expected(receipt),
                withUnsafeBytes(of: &length) { Data($0) } + payload)
    }

    func testAuthorizedStreamSendsExactSAPFAndAcceptsOnlyExpectedReceipt() async throws {
        let attempt = try session()
        let challenge = await attempt.challenge
        let (expected, frame) = try authorizedFixture(challenge)
        let generation = UUID()
        let wire = try XCTUnwrap(MacPeerOwnerRequestFrame.encodeFreshness(
            requestID: expected.requestID, daemonGeneration: generation, rosterEpoch: expected.rosterEpoch,
            expectedRevision: expected.revision - 1, serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.clientPublicKey, nonce: challenge.nonce))
        XCTAssertEqual(wire.count, 161)
        let reader = ChunkReader(frame)
        let verified = try await attempt.verifyAuthorizedStream(expected: expected, daemonGeneration: generation,
            send: { bytes, _ in XCTAssertEqual(bytes, wire) },
            read: { count, deadline in await reader.read(count, deadline) },
            readPersistedPin: { self.pin })
        XCTAssertTrue(verified.matches(expected))
    }

    func testAuthorizedStreamRejectsValidSignedButSubstitutedOwnerContext() async throws {
        for mode in 0..<4 {
            let attempt = try session()
            let (original, frame) = try authorizedFixture(await attempt.challenge)
            let expected = MacEnrollmentAddressReceipt.Expected(requestID: original.requestID,
                transactionID: mode == 0 ? UUID() : original.transactionID,
                serverPublicKey: original.serverPublicKey, clientPublicKey: original.clientPublicKey,
                rosterEpoch: mode == 1 ? UUID() : original.rosterEpoch,
                revision: mode == 2 ? original.revision + 1 : original.revision,
                slot: mode == 3 ? 3 : original.slot)
            let reader = ChunkReader(frame)
            do {
                _ = try await attempt.verifyAuthorizedStream(expected: expected, daemonGeneration: UUID(),
                    send: { _, _ in }, read: { count, deadline in await reader.read(count, deadline) },
                    readPersistedPin: { self.pin })
                XCTFail("substituted owner context accepted")
            } catch EnrollmentReceiptFreshnessSession.Failure.wrongGrant {}
            do {
                _ = try await attempt.verifyAuthorizedStream(expected: original, daemonGeneration: UUID(),
                    send: { _, _ in XCTFail("spent attempt sent") }, read: { _, _ in nil },
                    readPersistedPin: { self.pin })
                XCTFail("attempt reused")
            } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
        }
    }

    func testAuthorizedStreamRejectsInvalidGenerationBeforeAnyIO() async throws {
        let attempt = try session()
        let (expected, _) = try authorizedFixture(await attempt.challenge)
        let zero = try XCTUnwrap(UUID(uuidString: "00000000-0000-0000-0000-000000000000"))
        do {
            _ = try await attempt.verifyAuthorizedStream(expected: expected, daemonGeneration: zero,
                send: { _, _ in XCTFail("invalid generation sent") },
                read: { _, _ in XCTFail("invalid generation read"); return nil },
                readPersistedPin: { XCTFail("invalid generation pin"); return self.pin })
            XCTFail("invalid generation accepted")
        } catch EnrollmentReceiptFreshnessSession.Failure.invalidIntent {}
        do {
            _ = try await attempt.verifyAuthorizedStream(expected: expected, daemonGeneration: UUID(),
                send: { _, _ in XCTFail("spent attempt sent") }, read: { _, _ in nil },
                readPersistedPin: { self.pin })
            XCTFail("attempt reused")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
    }

    func testAuthorizedExchangeClaimsOnceAndHistoricalRecoveryNeverReclaims() async throws {
        let attempt = try session()
        let (expected, frame) = try authorizedFixture(await attempt.challenge)
        let reader = ChunkReader(frame)
        var stored: Data?
        var inserts = 0
        let claim = try await attempt.verifyAuthorizedAndClaim(expected: expected, daemonGeneration: UUID(),
            send: { _, _ in }, read: { count, deadline in await reader.read(count, deadline) },
            readPersistedPin: { self.pin }, claim: { verified in
                try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {},
                    readClaim: { stored }, insertIfAbsent: { inserts += 1; stored = $0; return .inserted })
            })
        XCTAssertEqual(claim.transactionID, expected.transactionID)
        XCTAssertEqual(inserts, 1)
        let recovered = try VerifiedEnrollmentReceiptPolicy.recoverEvidence(expected: expected,
            readPersistedPin: { self.pin }, readClaim: { stored })
        XCTAssertEqual(recovered.transactionID, claim.transactionID)
        do {
            _ = try await attempt.verifyAuthorizedAndClaim(expected: expected, daemonGeneration: UUID(),
                send: { _, _ in XCTFail("replayed send") }, read: { _, _ in nil },
                readPersistedPin: { self.pin }, claim: { _ in
                    XCTFail("replayed claim"); throw EnrollmentReceiptFreshnessSession.Failure.spent
                })
            XCTFail("replayed")
        } catch EnrollmentReceiptFreshnessSession.Failure.spent {}
        XCTAssertEqual(inserts, 1)
    }

    func testAuthorizedExchangeNeverClaimsSubstitutedOrAbandonedReply() async throws {
        for abandon in [false, true] {
            let attempt = try session()
            let (original, frame) = try authorizedFixture(await attempt.challenge)
            let expected = MacEnrollmentAddressReceipt.Expected(requestID: original.requestID,
                transactionID: abandon ? original.transactionID : UUID(),
                serverPublicKey: original.serverPublicKey, clientPublicKey: original.clientPublicKey,
                rosterEpoch: original.rosterEpoch, revision: original.revision, slot: original.slot)
            let reader = ChunkReader(frame)
            do {
                _ = try await attempt.verifyAuthorizedAndClaim(expected: expected, daemonGeneration: UUID(),
                    send: { _, _ in },
                    read: { count, deadline in
                        let chunk = await reader.read(count, deadline)
                        if abandon && chunk == nil { await attempt.abandon() }
                        return chunk
                    }, readPersistedPin: { self.pin }, claim: { _ in
                        XCTFail("invalid response reached claim")
                        throw EnrollmentReceiptFreshnessSession.Failure.wrongGrant
                    })
                XCTFail("invalid response accepted")
            } catch {
                XCTAssertEqual(error as? EnrollmentReceiptFreshnessSession.Failure, abandon ? .spent : .wrongGrant)
            }
        }
    }

    func testExpiryDuringDurableClaimReturnsOnlyHistoricalEvidence() async throws {
        var clock = ContinuousClock().now
        let attempt = try session(now: { clock })
        let (expected, frame) = try authorizedFixture(await attempt.challenge)
        let reader = ChunkReader(frame)
        var stored: Data?
        do {
            _ = try await attempt.verifyAuthorizedAndClaim(expected: expected, daemonGeneration: UUID(),
                send: { _, _ in }, read: { count, deadline in await reader.read(count, deadline) },
                readPersistedPin: { self.pin }, claim: { verified in
                    let result = try VerifiedEnrollmentReceiptPolicy.claim(verified, verifyLocalState: {},
                        readClaim: { stored }, insertIfAbsent: { stored = $0; return .inserted })
                    clock = clock.advanced(by: .seconds(31))
                    return result
                })
            XCTFail("expired claim returned as fresh")
        } catch EnrollmentReceiptFreshnessSession.Failure.expired {}
        XCTAssertNotNil(stored)
        XCTAssertEqual(try VerifiedEnrollmentReceiptPolicy.recoverEvidence(expected: expected,
            readPersistedPin: { self.pin }, readClaim: { stored }).transactionID, expected.transactionID)
    }
}
