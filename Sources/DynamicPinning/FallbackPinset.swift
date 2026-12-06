import Foundation

/// Source of the **Fallback pinset** bundled with the app.
///
/// The app ships a signed fallback file, `PinsFallback.json`, in its main bundle. It is
/// produced at build time by requesting each configured domain from the live service with
/// `GET /v1/pins?domain=<domain>&fallback=1`.
///
/// The file format is a single JSON object mapping a configured host to its compact JWS string.
/// Wildcard keys are not supported: pin sets are minted for concrete hosts.
///
/// ```json
/// {
///   "api.example.com": "eyJhbGciOiJFUzI1NiIsImtpZCI6Ii4uLiJ9.eyJkb21haW4iOi...",
///   "cdn.example.com": "eyJhbGciOiJFUzI1NiIsImtpZCI6Ii4uLiJ9.eyJkb21haW4iOi..."
/// }
/// ```
///
/// Only the JWS is stored. Every token is verified by `CryptoService` (ES256 signature,
/// `exp`, `iat` and domain) before any of its pins are trusted, so a tampered or expired
/// file fails closed.
protocol FallbackPinsetSource {
    /// Returns the fallback JWS for a configured domain, if the source has one.
    ///
    /// - Parameter domain: A configured domain or wildcard pattern.
    func jws(forDomain domain: String) -> String?
}

/// Looks a configured domain up in a fallback document.
///
/// Prefers an exact key. When the document is keyed by a wildcard pattern instead, matches
/// exactly one extra label with a dot boundary, mirroring `PinningSessionDelegate`.
func fallbackJWS(forDomain domain: String, in document: [String: String]) -> String? {
    let key = normalizedPinsetDomain(domain)

    if let jws = document[key] {
        return jws
    }

    for (pattern, jws) in document where pattern.hasPrefix("*.") {
        let suffix = String(pattern.dropFirst(2))
        guard !suffix.isEmpty, key.hasSuffix("." + suffix) else { continue }
        let prefix = key.dropLast(suffix.count + 1)
        if !prefix.isEmpty && !prefix.contains(".") {
            return jws
        }
    }

    return nil
}

/// Reads `PinsFallback.json` from a bundle, the app's main bundle by default.
///
/// The bundle is injectable so tests (and host apps with custom resource bundles) can point
/// the SDK at a different resource without changing the public API.
final class BundledFallbackPinsetSource: FallbackPinsetSource {

    /// The fallback resource name, without its extension.
    static let resourceName = "PinsFallback"

    /// The fallback resource extension.
    static let resourceExtension = "json"

    private let bundle: Bundle
    private let lock = NSLock()
    private var document: [String: String]?

    init(bundle: Bundle = .main) {
        self.bundle = bundle
    }

    func jws(forDomain domain: String) -> String? {
        return fallbackJWS(forDomain: domain, in: loadDocument())
    }

    /// Loads and caches the parsed document. A missing or malformed file becomes an empty
    /// document, which makes every domain fail closed.
    private func loadDocument() -> [String: String] {
        lock.lock()
        defer { lock.unlock() }

        if let document = document {
            return document
        }

        let loaded = Self.readDocument(from: bundle) ?? [:]
        document = loaded
        return loaded
    }

    private static func readDocument(from bundle: Bundle) -> [String: String]? {
        guard let url = bundle.url(
            forResource: resourceName,
            withExtension: resourceExtension
        ) else {
            return nil
        }

        guard let data = try? Data(contentsOf: url) else {
            NSLog("[DynamicPinning] Failed to read bundled fallback pinset at: \(url.lastPathComponent)")
            return nil
        }

        return decode(data)
    }

    /// Decodes the fallback document, normalizing its keys and dropping empty tokens.
    static func decode(_ data: Data) -> [String: String]? {
        guard let raw = try? JSONDecoder().decode([String: String].self, from: data) else {
            NSLog("[DynamicPinning] Bundled fallback pinset is not a JSON object of JWS strings")
            return nil
        }

        var document: [String: String] = [:]
        for (domain, jws) in raw {
            let key = normalizedPinsetDomain(domain)
            guard !key.isEmpty, !jws.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                continue
            }
            document[key] = jws
        }
        return document
    }
}
