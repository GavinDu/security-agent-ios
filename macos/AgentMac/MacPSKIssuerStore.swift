import Foundation
import CryptoKit
import Security

/// Mac-only data-protection Keychain; one unresolved stage per server/client.
/// No secret output, legacy fallback, deletion, overwrite, QR or profile
/// storage. Signed daemon access and cross-process owner fencing are required
/// before live use; the trusted verifyOwner callback is NOT authentication.
enum MacPSKIssuerStore {
    enum Failure: Error { case invalidBinding, invalidRecord, osStatus(OSStatus) }

    private static func query(_ context: PeerPSKConfidentialEnvelope.Context) throws -> [String: Any] {
        guard context.requirement.isValid(serverPublicKey: context.serverPublicKey) else {
            throw Failure.invalidBinding
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.gavindu.securityagent.mac.psk-stage.v1",
            kSecAttrAccount as String: context.serverPublicKey + ":" + context.requirement.clientPublicKey,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }

    private static func read(_ context: PeerPSKConfidentialEnvelope.Context) throws -> Data? {
        var q = try query(context)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure.osStatus(status) }
        guard let bytes = item as? Data, (1...2048).contains(bytes.count) else { throw Failure.invalidRecord }
        return bytes
    }

    static func makeSession(context: PeerPSKConfidentialEnvelope.Context,
        authenticatedExporter: SymmetricKey, verifyOwner: @escaping @Sendable () throws -> Void)
        throws -> MacPSKIssuerSession {
        try MacPSKIssuerSession(context: context, authenticatedExporter: authenticatedExporter,
            verifyOwner: verifyOwner, readStage: { try read(context) }, insertIfAbsent: { bytes in
                var q = try query(context)
                q[kSecValueData as String] = bytes
                q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                let status = SecItemAdd(q as CFDictionary, nil)
                if status == errSecDuplicateItem { throw PeerPSKBindingPolicy.StageError.alreadyStaged }
                guard status == errSecSuccess else { throw Failure.osStatus(status) }
            })
    }
}
