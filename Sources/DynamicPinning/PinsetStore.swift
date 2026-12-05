import Foundation
import Security

/// A verified set of **Pins** for one configured domain, together with its validity window.
///
/// A `Pinset` is only ever produced by signature-verifying a `StoredPinset`'s JWS. The `iat` is
/// kept even after the pinset expires so it can still act as the per-domain **Anti-rollback**
/// marker.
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

/// A signed pinset envelope as persisted.
///
/// Only the compact JWS is stored. Every load re-verifies its ES256 signature and claims before
/// trusting any pin, so writing the Keychain is not enough to inject pins: an attacker would also
/// need the signing key. The decoded `pins` / `exp` / `iat` are deliberately not persisted.
struct StoredPinset: Codable, Equatable {
    /// The normalized configured domain (or wildcard pattern) the JWS is keyed under.
    let domain: String
    /// The compact JWS (`header.payload.signature`) returned by the pinning service.
    let jws: String
}

/// Persistence for signed **Pinsets**.
///
/// Implementations store the JWS verbatim and return it even after it has expired: callers
/// re-verify the signature, and the issue time must survive expiry so an older replayed pinset
/// is rejected even after the pins themselves are no longer usable.
protocol PinsetStore: AnyObject {
    /// Stores or replaces the signed JWS for `domain` under its normalized key.
    func save(domain: String, jws: String)
    /// Loads the stored signed JWS for `domain`, including an expired one.
    func load(domain: String) -> StoredPinset?
    /// Removes the stored JWS (and therefore its anti-rollback marker) for `domain`.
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
    private var pinsets: [String: StoredPinset] = [:]

    func save(domain: String, jws: String) {
        let key = normalizedPinsetDomain(domain)
        lock.lock()
        pinsets[key] = StoredPinset(domain: key, jws: jws)
        lock.unlock()
    }

    func load(domain: String) -> StoredPinset? {
        lock.lock()
        defer { lock.unlock() }
        return pinsets[normalizedPinsetDomain(domain)]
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

/// Stores signed **Pinsets** as generic-password items in the Keychain.
///
/// One item per normalized domain, under a fixed service name. The value is the signed JWS as
/// JSON, so all of the pinset's claims travel with their signature and are re-verified on every
/// load. Items are accessible after the first device unlock so a background launch can still pin
/// requests, including on a locked-to-foreground device.
final class KeychainPinsetStore: PinsetStore {
    /// The Keychain service name shared by every pinset item.
    static let service = "com.dynapins.sdk.pinsets"

    private let service: String
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(service: String = KeychainPinsetStore.service) {
        self.service = service
    }

    func save(domain: String, jws: String) {
        let key = normalizedPinsetDomain(domain)
        let pinset = StoredPinset(domain: key, jws: jws)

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

    func load(domain: String) -> StoredPinset? {
        var itemQuery = query(for: domain)
        itemQuery[kSecReturnData as String] = true
        itemQuery[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(itemQuery as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let pinset = try? decoder.decode(StoredPinset.self, from: data) else {
            return nil
        }
        return pinset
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
