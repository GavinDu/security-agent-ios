import Foundation
import CryptoKit

/// Device-local independently authorized expectation, persisted BEFORE
/// accepting a Mac installation assertion. No remote authorization,
/// dispatch, installation or activation. Caller holds both local leases
/// and has independently authenticated the expected context.
enum PeerPSKInstallationIntentPolicy {
    typealias Expected = PeerPSKInstallationEvidencePolicy.Expected
    enum Failure: Error, Equatable {
        case invalidContext, missingStage, missingIntent, conflictingIntent, changedStage, changedPin, alreadyReserved
    }

    private struct Context: Codable {
        let version: Int
        let expected: Expected
        let signingPin: Data
    }

    private struct Record: Codable {
        let context: Context
        let stageBinding: Data
    }

    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(value)
        guard (1...4096).contains(bytes.count) else { throw Failure.invalidContext }
        return bytes
    }

    /// The binding is kept exclusively in device-only Keychain, not in
    /// profiles, wire data or logs. It detects replacement of a canonical
    /// stage with a different secret even for the same peer/transaction.
    private static func canonical(expected: Expected, pin: Data, stage: Data) throws -> Data {
        guard expected.isValid, pin.count == 32, pin.contains(where: { $0 != 0 }),
              pin != Data(base64Encoded: expected.serverPublicKey),
              pin != Data(base64Encoded: expected.requirement.clientPublicKey),
              (try? Curve25519.Signing.PublicKey(rawRepresentation: pin)) != nil
            else { throw Failure.invalidContext }
        guard let secret = try PeerPSKBindingPolicy.select(serverPublicKey: expected.serverPublicKey,
            clientPublicKey: expected.requirement.clientPublicKey, legacyPresent: false,
            boundRecord: stage, requirement: expected.requirement) else { throw Failure.missingStage }
        let context = Context(version: 1, expected: expected, signingPin: pin)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret),
            salt: expected.challenge, info: Data("security-agent/psk-installation-intent/key/v1".utf8),
            outputByteCount: 32)
        let message = Data("security-agent/psk-installation-intent/stage/v1\u{0}".utf8) + (try encode(context))
        let binding = Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
        return try encode(Record(context: context, stageBinding: binding))
    }

    /// Fresh reservation only; even an exact duplicate is recovery-only.
    /// Failed/ambiguous writes cannot be turned into a second reservation.
    static func reserve(expected: Expected, verifyLocalState: () throws -> Void,
        readPin: () throws -> Data, readStage: () throws -> Data?,
        readIntent: () throws -> Data?, insertIfAbsent: (Data) throws -> ImmutableIdentityInstaller.InsertResult)
        throws {
        try verifyLocalState()
        let pin = try readPin()
        guard let stage = try readStage() else { throw Failure.missingStage }
        let bytes = try canonical(expected: expected, pin: pin, stage: stage)
        if let existing = try readIntent() {
            throw existing == bytes ? Failure.alreadyReserved : Failure.conflictingIntent
        }
        try verifyLocalState()
        guard try readPin() == pin else { throw Failure.changedPin }
        guard try readStage() == stage else { throw Failure.changedStage }
        let result = try insertIfAbsent(bytes)
        try verifyLocalState()
        guard try readPin() == pin else { throw Failure.changedPin }
        guard try readStage() == stage else { throw Failure.changedStage }
        guard let after = try readIntent() else { throw Failure.missingIntent }
        guard after == bytes else { throw Failure.conflictingIntent }
        guard result == .inserted else { throw Failure.alreadyReserved }
    }

    /// Read-only exact validation, not a capability or a fresh reservation.
    /// Expected context is supplied independently; never inferred from an
    /// incoming assertion or from the intent record being validated.
    static func verify(expected: Expected, verifyLocalState: () throws -> Void,
        readPin: () throws -> Data, readStage: () throws -> Data?, readIntent: () throws -> Data?) throws {
        try verifyLocalState()
        let pin = try readPin()
        guard let stage = try readStage() else { throw Failure.missingStage }
        let bytes = try canonical(expected: expected, pin: pin, stage: stage)
        guard let before = try readIntent() else { throw Failure.missingIntent }
        guard before == bytes else { throw Failure.conflictingIntent }
        try verifyLocalState()
        guard try readPin() == pin else { throw Failure.changedPin }
        guard try readStage() == stage else { throw Failure.changedStage }
        guard try readIntent() == before else { throw Failure.conflictingIntent }
    }
}
