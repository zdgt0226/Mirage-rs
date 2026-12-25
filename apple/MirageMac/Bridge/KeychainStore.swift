import Foundation
import Security

/// macOS Keychain storage for sensitive node URIs/credentials, with a safe
/// Application Support fallback when running unsigned/ad-hoc development builds
/// without Keychain access groups.
final class KeychainStore {
    static let shared = KeychainStore()
    private let service = "com.mirage.macos.credentials"
    private let fallbackDir: URL

    private init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        self.fallbackDir = appSupport.appendingPathComponent("MirageMac", isDirectory: true)
        try? FileManager.default.createDirectory(at: fallbackDir, withIntermediateDirectories: true)
    }

    func saveSecret(_ data: Data, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)

        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        if status != errSecSuccess {
            saveFallback(data, account: account)
        }
    }

    func loadSecret(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return data
        }
        return loadFallback(account: account)
    }

    func deleteSecret(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        let file = fallbackFile(for: account)
        try? FileManager.default.removeItem(at: file)
    }

    private func fallbackFile(for account: String) -> URL {
        let safe = account.replacingOccurrences(of: "[^a-zA-Z0-9._-]", with: "_", options: .regularExpression)
        return fallbackDir.appendingPathComponent(".\(safe).bin")
    }

    private func saveFallback(_ data: Data, account: String) {
        let url = fallbackFile(for: account)
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func loadFallback(account: String) -> Data? {
        try? Data(contentsOf: fallbackFile(for: account))
    }
}
