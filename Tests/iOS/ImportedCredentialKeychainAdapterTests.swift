import Foundation
import Security
import XCTest
@testable import AgentApp

final class ImportedCredentialKeychainAdapterTests: XCTestCase {
    private final class MemoryAdapter: ImportedCredentialKeychainAdapter {
        private(set) var items: [[String: Any]] = []

        func add(_ attributes: [String: Any]) -> OSStatus {
            let account = attributes[kSecAttrAccount as String] as? String
            if items.contains(where: { ($0[kSecAttrAccount as String] as? String) == account }) {
                return errSecDuplicateItem
            }
            items.append(attributes)
            return errSecSuccess
        }

        func read(_ query: [String: Any]) -> (status: OSStatus, data: Data?) {
            let account = query[kSecAttrAccount as String] as? String
            guard let item = items.first(where: { ($0[kSecAttrAccount as String] as? String) == account }) else {
                return (errSecItemNotFound, nil)
            }
            return (errSecSuccess, item[kSecValueData as String] as? Data)
        }
    }

    func testItemAttributesAreDeviceOnlyAndNonSynchronizable() {
        let bytes = Data([1, 2, 3])
        let item = ImportedCredentialKeychainItemPolicy.attributes(
            baseQuery: [kSecAttrAccount as String: "wireguard.imported-credential.v1.generation"],
            bytes: bytes
        )
        XCTAssertEqual(item[kSecValueData as String] as? Data, bytes)
        XCTAssertEqual(item[kSecAttrAccessible as String] as? String,
                       kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertEqual(item[kSecAttrSynchronizable as String] as? Bool, false)

        let query = ImportedCredentialKeychainItemPolicy.readQuery(
            baseQuery: [kSecAttrAccount as String: "wireguard.imported-credential.v1.generation"]
        )
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, false)
    }

    func testAdapterInsertIsInsertOnlyAndReadReturnsExactBytes() {
        let adapter = MemoryAdapter()
        let bytes = Data([9, 8, 7])
        let item = ImportedCredentialKeychainItemPolicy.attributes(
            baseQuery: [kSecAttrAccount as String: "generation-a"], bytes: bytes
        )
        XCTAssertEqual(adapter.add(item), errSecSuccess)
        XCTAssertEqual(adapter.add(item), errSecDuplicateItem)
        let read = adapter.read(ImportedCredentialKeychainItemPolicy.readQuery(
            baseQuery: [kSecAttrAccount as String: "generation-a"]
        ))
        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.data, bytes)
        XCTAssertEqual(adapter.items.count, 1)
    }
}
