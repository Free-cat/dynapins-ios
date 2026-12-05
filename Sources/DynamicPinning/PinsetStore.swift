import Foundation
import Security

/// A verified set of **Pins** for one configured domain, together with its validity window.
///
/// A `Pinset` is persisted after its JWS has been signature-verified. The `iat` is kept even
/// after the pinset expires so it can still act as the per-domain **Anti-rollback** marker.
struct Pinset: Codable, Equatable {
    /// The normalized configured domain (or wildcard pattern) this pinset belongs to.
    let domain: String
    /// Base64-encoded SHA-256 SPKI pins.
    let pins: [String]
    /// The moment after which `pins` must no longer authorize a connection.
    let expiresAt: Date
    /// The JWS issue time, the **Anti-rollback** marker.
    let iat: Int

    /// Whether the pinset can no longer authorize a connection at `date`.
    func isExpired(at date: Date) -> Bool {
        return expiresAt <= date
    }
}

/// Persistence for verified **Pinsets**.
///
/// Implementations must return an expired pinset from `load(domain:)`. Callers decide whether
/// its `pins` are still usable, while `lastIat(domain:)` keeps returning the issue time so an
/// older replayed pinset is rejected even after expiry.
protocol PinsetStore: AnyObject {
    /// Stores or replaces the pinset for `domain` under its normalized key.
    func save(domain: String, pins: [String], expiresAt: Date, iat: Int)
    /// Loads the stored pinset for `domain`, including an expired one.
    func load(domain: String) -> Pinset?
    /// Returns the stored issue time for `domain`, including for an expired pinset.
    func lastIat(domain: String) -> Int?
    /// Removes the pinset and its anti-rollback marker for `domain`.
    func delete(domain: String)
    /// All domains that currently have a stored pinset.
    func allDomains() -> [String]
}

/// Normalizes a domain or wildcard pattern for use as a store key.
///
/// Lowercases, trims whitespace and drops a trailing root dot so lookups are stable.
func normalizedPinsetDomain(_ domain: String) -> String {
    var normalized = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    while normalized.hasSuffix(".") {
        normalized.removeLast()
    }
    return normalized
}

// MARK: - In-memory store

/// An in-memory `PinsetStore` for tests and previews.
final class InMemoryPinsetStore: PinsetStore {
    private let lock = NSLock()
    private var pinsets: [String: Pinset] = [:]

    func save(domain: String, pins: [String], expiresAt: Date, iat: Int) {
        let key = normalizedPinsetDomain(domain)
        lock.lock()
        pinsets[key] = Pinset(domain: key, pins: pins, expiresAt: expiresAt, iat: iat)
        lock.unlock()
    }

    func load(domain: String) -> Pinset? {
        lock.lock()
        defer { lock.unlock() }
        return pinsets[normalizedPinsetDomain(domain)]
    }

    func lastIat(domain: String) -> Int? {
        return load(domain: domain)?.iat
    }

    func delete(domain: String) {
        lock.lock()
        pinsets.removeValue(forKey: normalizedPinsetDomain(domain))
        lock.unlock()
    }

    func allDomains() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return pinsets.keys.sorted()
    }
}

// MARK: - Keychain store

/// Stores verified **Pinsets** as generic-password items in the Keychain.
///
/// One item per normalized domain, under a fixed service name. The value is JSON so the
/// pinset's `exp` and `iat` travel with it. Items are accessible after the first device unlock
/// so a background launch can still pin requests, including on a locked-to-foreground device.
final class KeychainPinsetStore: PinsetStore {
    /// The Keychain service name shared by every pinset item.
    static let service = "com.dynapins.sdk.pinsets"

    private let service: String
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    init(service: String = KeychainPinsetStore.service) {
        self.service = service
        self.encoder = JSONEncoder()
        self.encoder.dateEncodingStrategy = .secondsSince1970
        self.decoder = JSONDecoder()
        self.decoder.dateDecodingStrategy = .secondsSince1970
    }

    func save(domain: String, pins: [String], expiresAt: Date, iat: Int) {
        let key = normalizedPinsetDomain(domain)
        let pinset = Pinset(domain: key, pins: pins, expiresAt: expiresAt, iat: iat)

        guard let data = try? encoder.encode(pinset) else {
            NSLog("[DynamicPinning] Failed to encode pinset for: \(key)")
            return
        }

        var attributes: [String: Any] = [kSecValueData as String: data]
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        // `kSecAttrAccessible` is honoured by the mobile keychains; macOS uses file-based
        // keychain items where the attribute is not accepted.
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        #endif

        var status = SecItemUpdate(query(for: key) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = query(for: key)
            addQuery.merge(attributes) { _, new in new }
            status = SecItemAdd(addQuery as CFDictionary, nil)
        }

        if status != errSecSuccess {
            NSLog("[DynamicPinning] Failed to persist pinset for \(key): OSStatus \(status)")
        }
    }

    func load(domain: String) -> Pinset? {
        var itemQuery = query(for: domain)
        itemQuery[kSecReturnData as String] = true
        itemQuery[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(itemQuery as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let pinset = try? decoder.decode(Pinset.self, from: data) else {
            return nil
        }
        return pinset
    }

    func lastIat(domain: String) -> Int? {
        return load(domain: domain)?.iat
    }

    func delete(domain: String) {
        let status = SecItemDelete(query(for: domain) as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            NSLog("[DynamicPinning] Failed to delete pinset for \(domain): OSStatus \(status)")
        }
    }

    func allDomains() -> [String] {
        let itemQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(itemQuery as CFDictionary, &result)
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
            return []
        }

        return items
            .compactMap { $0[kSecAttrAccount as String] as? String }
            .sorted()
    }

    private func query(for domain: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: normalizedPinsetDomain(domain)
        ]
    }
}
