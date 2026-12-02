import Foundation
import CryptoKit
import XCTest
@testable import AgentApp

final class PeerPSKInstallationEvidenceTests: XCTestCase {
    private typealias P = PeerPSKInstallationEvidencePolicy
    private func key(_ n: UInt8) -> String { Data(repeating: n, count: 32).base64EncodedString() }

    private func expected() -> P.Expected {
        .init(serverPublicKey: key(42), requirement: .init(transactionID: UUID(), clientPublicKey: key(7)),
            daemonGeneration: UUID(), rosterEpoch: UUID(), rosterRevision: 2, challenge: Data(repeating: 9, count: 32))
    }

    private func stage(_ scope: P.Expected, secret: Data) throws -> Data {
        var bytes: Data?
        _ = try PeerPSKBindingPolicy.stageInitial(serverPublicKey: scope.serverPublicKey,
            requirement: scope.requirement, secret: secret, verifyLocalState: {},
            readStage: { bytes }, insertIfAbsent: { bytes = $0 })
        return try XCTUnwrap(bytes)
    }

    func testExactProofInsertAndRecovery() throws {
        let scope = expected(), secret = Data(repeating: 17, count: 32)
        let signer = Curve25519.Signing.PrivateKey()
        let assertion = P.Assertion(expected: scope)
        let bytes = try P.canonicalAssertion(assertion), proof = try P.makeProof(assertion: assertion, secret: secret)
        let sig = try signer.signature(for: P.signingMessage(assertionBytes: bytes, proof: proof))
        let local = try stage(scope, secret: secret)
        var record: Data?
        var inserts = 0
        func persist() throws {
            try P.persist(expected: scope, assertionBytes: bytes, proof: proof, signature: sig,
                verifyLocalState: {}, readPin: { signer.publicKey.rawRepresentation }, readStage: { local },
                readRecord: { record }, insertIfAbsent: { record = $0; inserts += 1; return .inserted })
        }
        try persist()
        XCTAssertThrowsError(try persist()) { XCTAssertEqual($0 as? P.Failure, .alreadyRecorded) }
        XCTAssertEqual(inserts, 1)
        let recovered = try P.recover(expected: scope, verifyLocalState: {}, readPin: { signer.publicKey.rawRepresentation },
            readStage: { local }, readRecord: { record })
        XCTAssertEqual(recovered.assertion, assertion)
    }

    func testWrongSecretSignerContextAndNoncanonicalAssertionRejected() throws {
        let scope = expected(), secret = Data(repeating: 17, count: 32)
        let signer = Curve25519.Signing.PrivateKey(), assertion = P.Assertion(expected: scope)
        let bytes = try P.canonicalAssertion(assertion), proof = try P.makeProof(assertion: assertion, secret: secret)
        let sig = try signer.signature(for: P.signingMessage(assertionBytes: bytes, proof: proof))
        let local = try stage(scope, secret: secret), other = try stage(scope, secret: Data(repeating: 18, count: 32))
        // Even a valid signer cannot substitute a proof of a different PSK.
        let otherProof = try P.makeProof(assertion: assertion, secret: Data(repeating: 18, count: 32))
        let otherSignature = try signer.signature(for: P.signingMessage(assertionBytes: bytes, proof: otherProof))
        for (context, pin, stageBytes, wire, tag, signature) in [
            (scope, signer.publicKey.rawRepresentation, other, bytes, proof, sig),
            (scope, signer.publicKey.rawRepresentation, local, bytes, otherProof, otherSignature),
            (scope, Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, local, bytes, proof, sig),
            (expected(), signer.publicKey.rawRepresentation, local, bytes, proof, sig),
            (scope, signer.publicKey.rawRepresentation, local, bytes + Data([10]), proof, sig),
            (scope, signer.publicKey.rawRepresentation, local, bytes, Data(proof.dropLast()), sig)
        ] {
            XCTAssertThrowsError(try P.persist(expected: context, assertionBytes: wire, proof: tag, signature: signature,
                verifyLocalState: {}, readPin: { pin }, readStage: { stageBytes },
                readRecord: { nil }, insertIfAbsent: { _ in XCTFail("invalid assertion inserted"); return .inserted }))
        }
    }

    func testInterruptedWriteAndStageDriftNeverReauthorize() throws {
        enum Interrupted: Error { case write }
        let scope = expected(), secret = Data(repeating: 17, count: 32)
        let signer = Curve25519.Signing.PrivateKey(), assertion = P.Assertion(expected: scope)
        let bytes = try P.canonicalAssertion(assertion), proof = try P.makeProof(assertion: assertion, secret: secret)
        let sig = try signer.signature(for: P.signingMessage(assertionBytes: bytes, proof: proof))
        let local = try stage(scope, secret: secret)
        var record: Data?
        XCTAssertThrowsError(try P.persist(expected: scope, assertionBytes: bytes, proof: proof, signature: sig,
            verifyLocalState: {}, readPin: { signer.publicKey.rawRepresentation }, readStage: { local },
            readRecord: { record }, insertIfAbsent: { record = $0; throw Interrupted.write }))
        XCTAssertNotNil(record)
        XCTAssertThrowsError(try P.persist(expected: scope, assertionBytes: bytes, proof: proof, signature: sig,
            verifyLocalState: {}, readPin: { signer.publicKey.rawRepresentation }, readStage: { local },
            readRecord: { record }, insertIfAbsent: { _ in XCTFail("second insert"); return .inserted }))
        var reads = 0
        XCTAssertThrowsError(try P.recover(expected: scope, verifyLocalState: {}, readPin: { signer.publicKey.rawRepresentation },
            readStage: { reads += 1; return reads == 1 ? local : nil }, readRecord: { record }))
    }
}
