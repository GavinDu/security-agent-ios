import CryptoKit
import Foundation
import XCTest
@testable import AgentApp

final class VerifiedEnrollmentReceiptPolicyTests: XCTestCase {
    private typealias Policy = VerifiedEnrollmentReceiptPolicy
    private struct Fixture {
        let signer: Curve25519.Signing.PrivateKey
        let bytes: Data
        let expected: MacEnrollmentAddressReceipt.Expected

        var trust: Policy.TrustContext {
            .init(signingPublicKey: signer.publicKey.rawRepresentation, expected: expected)
        }

        func verified() throws -> Policy.Verified {
            try Policy.verify(receiptBytes: bytes,
                signature: signer.signature(for: Policy.signingMessage(receiptBytes: bytes)), trust: trust)
        }
    }

    private func fixture(slot: UInt8 = 2, requestID: UUID = UUID()) throws -> Fixture {
        let server = Data(repeating: 42, count: 32).base64EncodedString()
        let client = Data(repeating: 7, count: 32).base64EncodedString()
        let expected = MacEnrollmentAddressReceipt.Expected(requestID: requestID,
            transactionID: UUID(), serverPublicKey: server, clientPublicKey: client,
            rosterEpoch: UUID(), revision: 1, slot: slot)
        let object: [String: Any] = ["version": 1, "kind": "enrollment-committed",
            "requestID": requestID.uuidString, "transactionID": expected.transactionID.uuidString,
            "serverPublicKey": server, "clientPublicKey": client,
            "rosterEpoch": expected.rosterEpoch.uuidString, "revision": 1, "slot": Int(slot)]
        // JSONEncoder canonical form also escapes slashes; keys here contain none.
        let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertNotNil(MacEnrollmentAddressReceipt.decodeUntrusted(bytes))
        return Fixture(signer: Curve25519.Signing.PrivateKey(), bytes: bytes, expected: expected)
    }

    func testAddressPlanBindsFreshClaimToExactProfileAndIdentity() throws {
        for slot in [UInt8(2), 3, 254] {
            let f = try fixture(slot: slot)
            var stored: Data?
            let claim = try Policy.claim(f.verified(), verifyLocalState: {}, readClaim: { stored },
                insertIfAbsent: { stored = $0; return .inserted })
            let profile = ServerProfile(publicKey: f.expected.serverPublicKey, endpoint: "home.example.org:51820")
            let digest = try profile.publicProfileDigest()
            let metadata = NativeProfileBindingPolicy.metadata(for: digest)
            let plan = try EnrollmentAddressPlan.propose(claim: claim, expected: f.expected,
                profile: profile, activePublicKey: f.expected.clientPublicKey,
                independentlyExpectedDigest: digest, nativeMetadata: metadata)
            XCTAssertEqual(try plan.ipv4Address(profile: profile, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata),
                "10.8.0.\(slot)")
            let proposed = try plan.proposedProfile(profile: profile, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata)
            XCTAssertEqual(proposed.enrollmentAddress?.slot, slot)
            XCTAssertEqual(proposed.enrollmentAddress?.requestID, f.expected.requestID)
            XCTAssertEqual(proposed.enrollmentAddress?.rosterEpoch, f.expected.rosterEpoch)
            XCTAssertEqual(proposed.nativeBindingVersion, 4)
            XCTAssertThrowsError(try plan.proposedProfile(profile: proposed, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata))
            XCTAssertThrowsError(try plan.ipv4Address(profile: profile, activePublicKey: f.expected.serverPublicKey, nativeMetadata: metadata))
            XCTAssertThrowsError(try plan.ipv4Address(profile: profile, activePublicKey: f.expected.clientPublicKey, nativeMetadata: nil))
            XCTAssertThrowsError(try plan.ipv4Address(profile: profile, activePublicKey: f.expected.clientPublicKey,
                nativeMetadata: NativeProfileBindingPolicy.metadata(for: digest, version: 3)))
            let changed = ServerProfile(publicKey: profile.publicKey, endpoint: "other.example.org:51820")
            XCTAssertThrowsError(try plan.ipv4Address(profile: changed, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata))
            var onDemand = profile
            onDemand.onDemand = true
            XCTAssertThrowsError(try plan.ipv4Address(profile: onDemand, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata))
            var full = profile
            full.routeMode = .full
            XCTAssertThrowsError(try plan.ipv4Address(profile: full, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata))
            var psk = profile
            psk.requiredPSK = .init(transactionID: UUID(), clientPublicKey: f.expected.clientPublicKey)
            XCTAssertThrowsError(try plan.ipv4Address(profile: psk, activePublicKey: f.expected.clientPublicKey, nativeMetadata: metadata))
            let wrong = MacEnrollmentAddressReceipt.Expected(requestID: f.expected.requestID,
                transactionID: f.expected.transactionID, serverPublicKey: f.expected.serverPublicKey,
                clientPublicKey: f.expected.clientPublicKey, rosterEpoch: UUID(),
                revision: f.expected.revision, slot: slot)
            XCTAssertThrowsError(try EnrollmentAddressPlan.propose(claim: claim, expected: wrong,
                profile: profile, activePublicKey: f.expected.clientPublicKey,
                independentlyExpectedDigest: digest, nativeMetadata: metadata))
            XCTAssertThrowsError(try EnrollmentAddressPlan.propose(claim: claim, expected: f.expected,
                profile: profile, activePublicKey: f.expected.clientPublicKey,
                independentlyExpectedDigest: digest, nativeMetadata: nil))
            XCTAssertThrowsError(try EnrollmentAddressPlan.propose(claim: claim, expected: f.expected,
                profile: profile, activePublicKey: f.expected.clientPublicKey,
                independentlyExpectedDigest: "wrong", nativeMetadata: metadata))
        }
    }

    func testSignatureRequiresIndependentPinExactContextAndDomain() throws {
        let f = try fixture()
        let signature = try f.signer.signature(for: Policy.signingMessage(receiptBytes: f.bytes))
        XCTAssertNoThrow(try f.verified())
        let wrong = Curve25519.Signing.PrivateKey()
        XCTAssertThrowsError(try Policy.verify(receiptBytes: f.bytes, signature: signature,
            trust: .init(signingPublicKey: wrong.publicKey.rawRepresentation, expected: f.expected)))
        let x25519Bytes = try XCTUnwrap(Data(base64Encoded: f.expected.serverPublicKey))
        XCTAssertThrowsError(try Policy.verify(receiptBytes: f.bytes, signature: signature,
            trust: .init(signingPublicKey: x25519Bytes, expected: f.expected))) {
            XCTAssertEqual($0 as? Policy.ClaimError, .invalidPin)
        }
        let clientKey = try XCTUnwrap(Data(base64Encoded: f.expected.clientPublicKey))
        XCTAssertThrowsError(try Policy.verify(receiptBytes: f.bytes, signature: signature,
            trust: .init(signingPublicKey: clientKey, expected: f.expected))) {
            XCTAssertEqual($0 as? Policy.ClaimError, .invalidPin)
        }
        let rawSignature = try f.signer.signature(for: f.bytes)
        XCTAssertThrowsError(try Policy.verify(receiptBytes: f.bytes, signature: rawSignature, trust: f.trust))
        XCTAssertThrowsError(try Policy.verify(receiptBytes: f.bytes,
            signature: Data(signature.dropLast()), trust: f.trust))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: f.bytes) as? [String: Any])
        object["slot"] = 3
        let changed = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        let changedSignature = try f.signer.signature(for: Policy.signingMessage(receiptBytes: changed))
        XCTAssertThrowsError(try Policy.verify(receiptBytes: changed, signature: changedSignature,
            trust: f.trust)) { XCTAssertEqual($0 as? Policy.ClaimError, .wrongContext) }
        let changedExpected = MacEnrollmentAddressReceipt.Expected(requestID: f.expected.requestID,
            transactionID: f.expected.transactionID, serverPublicKey: f.expected.serverPublicKey,
            clientPublicKey: f.expected.clientPublicKey, rosterEpoch: f.expected.rosterEpoch,
            revision: f.expected.revision, slot: 3)
        XCTAssertThrowsError(try Policy.verify(receiptBytes: changed, signature: signature,
            trust: .init(signingPublicKey: f.trust.signingPublicKey, expected: changedExpected))) {
            XCTAssertEqual($0 as? Policy.ClaimError, .invalidSignature)
        }
        object["unknown"] = true
        let noncanonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertThrowsError(try Policy.verify(receiptBytes: noncanonical, signature: signature, trust: f.trust))
    }

    func testAtomicClaimAndDuplicateRaceNeverReturnSecondPermission() throws {
        let f = try fixture()
        let verified = try f.verified()
        var stored: Data?
        var writes = 0
        let insert: (Data) throws -> Policy.InsertResult = { bytes in
            writes += 1
            if stored != nil { return .alreadyExists }
            stored = bytes
            return .inserted
        }
        let claim = try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored }, insertIfAbsent: insert)
        XCTAssertEqual(claim.requestID, f.expected.requestID)
        XCTAssertEqual(claim.reservation.slot, 2)
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {},
            readClaim: { stored }, insertIfAbsent: insert)) {
            XCTAssertEqual($0 as? Policy.ClaimError, .alreadyClaimed)
        }
        XCTAssertEqual(writes, 1)
        let other = try fixture(slot: 3, requestID: f.expected.requestID).verified()
        XCTAssertThrowsError(try Policy.claim(other, verifyLocalState: {},
            readClaim: { stored }, insertIfAbsent: insert)) {
            XCTAssertEqual($0 as? Policy.ClaimError, .conflictingClaim)
        }
        XCTAssertEqual(writes, 1)
        // A competing insertion won between initial read and our SecItemAdd.
        stored = nil
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { stored = $0; return .alreadyExists })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .alreadyClaimed)
        }
    }

    func testAmbiguousWriteAndFailedPostconditionStayConsumed() throws {
        enum Failure: Error { case io }
        let verified = try fixture().verified()
        var stored: Data?
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { stored = $0; throw Failure.io }))
        XCTAssertNotNil(stored)
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { _ in XCTFail("must not redispatch"); return .inserted })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .alreadyClaimed)
        }
        stored = nil
        var checks = 0
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {
            checks += 1
            if checks == 3 { throw Failure.io }
        }, readClaim: { stored }, insertIfAbsent: { stored = $0; return .inserted }))
        XCTAssertNotNil(stored)
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { _ in XCTFail("consumed"); return .inserted }))
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { nil },
            insertIfAbsent: { _ in .inserted })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .missingReadback)
        }
    }

    func testSharedEnvelopeCanonicalVerificationAndOpaqueClaim() throws {
        let f = try fixture()
        let receipt = try XCTUnwrap(MacEnrollmentAddressReceipt.decodeUntrusted(f.bytes))
        let signature = try f.signer.signature(for: Policy.signingMessage(receiptBytes: f.bytes))
        let envelope = try MacSignedEnrollmentReceipt.make(receipt: receipt, signature: signature,
            expectedSigner: f.trust.signingPublicKey)
        let wire = try XCTUnwrap(envelope.canonicalWireBytes())
        let verified = try MacSignedEnrollmentReceipt.verifyWire(wire, trust: f.trust)
        XCTAssertEqual(verified.requestID, f.expected.requestID)
        XCTAssertEqual(verified.signingPublicKey, f.trust.signingPublicKey)
        var saved: Data?
        let claimed = try Policy.claim(verified, verifyLocalState: {}, readClaim: { saved },
            insertIfAbsent: { saved = $0; return .inserted })
        XCTAssertEqual(claimed.reservation.slot, f.expected.slot)
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { saved },
            insertIfAbsent: { _ in XCTFail("duplicate dispatch"); return .inserted }))
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(wire, trust: .init(
            signingPublicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation,
            expected: f.expected)))
        let wrong = MacEnrollmentAddressReceipt.Expected(requestID: UUID(),
            transactionID: f.expected.transactionID, serverPublicKey: f.expected.serverPublicKey,
            clientPublicKey: f.expected.clientPublicKey, rosterEpoch: f.expected.rosterEpoch,
            revision: f.expected.revision, slot: f.expected.slot)
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(wire,
            trust: .init(signingPublicKey: f.trust.signingPublicKey, expected: wrong)))
    }

    func testSharedEnvelopeRejectsMalformedNoncanonicalAndInjectedTrust() throws {
        let f = try fixture()
        let receipt = try XCTUnwrap(MacEnrollmentAddressReceipt.decodeUntrusted(f.bytes))
        let envelope = try MacSignedEnrollmentReceipt.make(receipt: receipt,
            signature: f.signer.signature(for: Policy.signingMessage(receiptBytes: f.bytes)),
            expectedSigner: f.trust.signingPublicKey)
        let wire = try XCTUnwrap(envelope.canonicalWireBytes())
        for bad in [Data(), Data(repeating: 0, count: 4097), Data(wire.dropLast()), Data(" ".utf8) + wire] {
            XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(bad, trust: f.trust))
        }
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: wire) as? [String: Any])
        object["signingPublicKey"] = f.trust.signingPublicKey.base64EncodedString()
        let injected = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(injected, trust: f.trust))
        object.removeValue(forKey: "signingPublicKey")
        object["version"] = 2
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(
            JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), trust: f.trust))
        object["version"] = 1
        object["signature"] = Data(repeating: 0, count: 64).base64EncodedString()
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(
            JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), trust: f.trust))
        // Canonical bytes must not silently accept duplicate JSON keys.
        let duplicate = Data(("{\"version\":1," + String(decoding: wire.dropFirst(), as: UTF8.self)).utf8)
        XCTAssertThrowsError(try MacSignedEnrollmentReceipt.verifyWire(duplicate, trust: f.trust))
    }

    func testInterruptedClaimRecoversHistoricalEvidenceButNeverReclaims() throws {
        enum Failure: Error { case interrupted }
        let f = try fixture(slot: 19)
        let verified = try f.verified()
        var stored: Data?
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { stored = $0; throw Failure.interrupted }))
        let evidence = try Policy.recoverEvidence(expected: f.expected,
            readPersistedPin: { f.trust.signingPublicKey }, readClaim: { stored })
        XCTAssertEqual(evidence.requestID, f.expected.requestID)
        XCTAssertEqual(evidence.transactionID, f.expected.transactionID)
        XCTAssertEqual(evidence.rosterEpoch, f.expected.rosterEpoch)
        XCTAssertEqual(evidence.revision, f.expected.revision)
        XCTAssertEqual(evidence.reservation.slot, 19)
        XCTAssertThrowsError(try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { _ in XCTFail("recovery permitted a second claim"); return .inserted })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .alreadyClaimed)
        }
    }

    func testClaimRecoveryRejectsSubstitutedContextPinAndRecord() throws {
        let f = try fixture()
        let verified = try f.verified()
        var stored: Data?
        _ = try Policy.claim(verified, verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { stored = $0; return .inserted })
        let exact = try XCTUnwrap(stored)
        let wrong = try fixture(slot: 3, requestID: f.expected.requestID)
        XCTAssertThrowsError(try Policy.recoverEvidence(expected: wrong.expected,
            readPersistedPin: { f.trust.signingPublicKey }, readClaim: { exact }))
        XCTAssertThrowsError(try Policy.recoverEvidence(expected: f.expected,
            readPersistedPin: { wrong.trust.signingPublicKey }, readClaim: { exact }))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: exact) as? [String: Any])
        object["signature"] = Data(repeating: 0, count: 64).base64EncodedString()
        let invalidSignature = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        object["signature"] = try f.signer.signature(for: Policy.signingMessage(receiptBytes: f.bytes)).base64EncodedString()
        object["extra"] = true
        let noncanonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        for bad in [Data(), Data(repeating: 0, count: 4097), Data(exact.dropLast()),
                    Data(" ".utf8) + exact, invalidSignature, noncanonical] {
            XCTAssertThrowsError(try Policy.recoverEvidence(expected: f.expected,
                readPersistedPin: { f.trust.signingPublicKey }, readClaim: { bad }))
        }
    }

    func testClaimRecoveryRejectsMissingAndChangedReadbackOrPin() throws {
        let f = try fixture()
        var stored: Data?
        _ = try Policy.claim(f.verified(), verifyLocalState: {}, readClaim: { stored },
            insertIfAbsent: { stored = $0; return .inserted })
        let exact = try XCTUnwrap(stored)
        for missing in [false, true] {
            var reads = 0
            XCTAssertThrowsError(try Policy.recoverEvidence(expected: f.expected,
                readPersistedPin: { f.trust.signingPublicKey }, readClaim: {
                    reads += 1
                    if reads == 1 { return exact }
                    return missing ? nil : Data(exact.dropLast())
                }))
        }
        var pins = 0
        XCTAssertThrowsError(try Policy.recoverEvidence(expected: f.expected,
            readPersistedPin: {
                pins += 1
                return pins == 3 ? Data(repeating: 1, count: 32) : f.trust.signingPublicKey
            }, readClaim: { exact })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .invalidPin)
        }
        XCTAssertThrowsError(try Policy.recoverEvidence(expected: f.expected,
            readPersistedPin: { f.trust.signingPublicKey }, readClaim: { nil })) {
            XCTAssertEqual($0 as? Policy.ClaimError, .missingReadback)
        }
    }

}
