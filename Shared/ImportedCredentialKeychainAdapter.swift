import Foundation
import Security

protocol ImportedCredentialKeychainAdapter {
    func add(_ attributes: [String: Any]) -> OSStatus
    func read(_ query: [String: Any]) -> (status: OSStatus, data: Data?)
}

struct SystemImportedCredentialKeychainAdapter: ImportedCredentialKeychainAdapter {
    func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    func read(_ query: [String: Any]) -> (status: OSStatus, data: Data?) {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        return (status, item as? Data)
    }
}

/// Explicit Keychain item attributes make the device-only/non-sync contract
/// testable without requiring a signed App Group entitlement in unit tests.
enum ImportedCredentialKeychainItemPolicy {
    static func attributes(baseQuery: [String: Any], bytes: Data) -> [String: Any] {
        var item = baseQuery
        item[kSecValueData as String] = bytes
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecAttrSynchronizable as String] = false
        return item
    }

    static func readQuery(baseQuery: [String: Any]) -> [String: Any] {
        var query = baseQuery
        query[kSecAttrSynchronizable as String] = false
        return query
    }
}
