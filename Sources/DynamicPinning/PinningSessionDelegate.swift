import Foundation
import Security

/// Enforces leaf-strict SPKI pinning for a `URLSession`.
///
/// For every server-trust challenge the delegate:
/// 1. Rejects hosts that are not a **Configured domain** and defers them to default TLS handling.
/// 2. Runs `SecTrustEvaluateWithError` (full chain, hostname, expiry) and cancels on failure.
/// 3. Snapshots the presented chain and authorizes only when the **Leaf certificate**'s
///    **Pin** is in the stored **Pinset** for the matching domain or **Wildcard pattern**.
///
/// An intermediate certificate pin never authorizes a connection on its own.
@available(iOS 14.0, macOS 10.15, *)
final class PinningSessionDelegate: NSObject, URLSessionDelegate {

    /// The outcome of applying the pinning policy to a host.
    enum AuthorizationDecision: Equatable {
        /// The leaf pin is in the pinset.
        case allow
        /// The host is configured but the connection must be rejected (fail-closed).
        case deny
        /// The host is not configured for pinning; use normal TLS validation.
        case performDefaultHandling
    }

    /// Serializes access to the configured patterns and pinsets.
    private let lock = NSLock()

    /// Domain patterns the app asked to pin. Hosts matching these are fail-closed.
    private var configuredPatterns: Set<String>

    /// Optional persistent store used as a fallback when no pinset is in memory yet.
    private let store: PinsetStore?

    /// Verified pinsets keyed by their (normalized) domain or wildcard pattern.
    private var pinsByPattern: [String: Set<String>] = [:]

    /// Hosts whose last authorization attempt was denied by the pin policy.
    ///
    /// This is a one-shot signal consumed by `PinningURLSession` so a true leaf mismatch
    /// triggers a refresh while a user-cancelled request (also `-999`) does not.
    private var pinFailures: Set<String> = []

    /// Creates a delegate for the given configured domains.
    ///
    /// - Parameters:
    ///   - configuredDomains: Domains and wildcard patterns that must be pinned.
    ///   - store: Optional pinset store read lazily when no in-memory pinset is available.
    init(configuredDomains: [String], store: PinsetStore? = nil) {
        self.configuredPatterns = Set(configuredDomains.map(Self.normalize))
        self.store = store
        super.init()
    }

    // MARK: - Pinset storage

    /// Stores a verified **Pinset** for a domain or wildcard pattern.
    ///
    /// Empty pin arrays are ignored so a failed or empty refresh cannot silently drop
    /// an existing pinset.
    ///
    /// - Parameters:
    ///   - domain: The domain or wildcard pattern the pins were issued for.
    ///   - pins: Base64-encoded SHA-256 SPKI pins.
    func updatePins(forDomain domain: String, pins: [String]) {
        guard !pins.isEmpty else {
            NSLog("[DynamicPinning] Ignoring empty pinset for: \(domain)")
            return
        }
        let pattern = Self.normalize(domain)
        lock.lock()
        pinsByPattern[pattern] = Set(pins)
        lock.unlock()
        NSLog("[DynamicPinning] Stored \(pins.count) pin(s) for: \(pattern)")
    }

    // MARK: - Pin failure signal

    /// Records that the pin policy denied `host`.
    ///
    /// Called by the authentication handler when the leaf pin did not match or when a
    /// configured host has no pinset (fail-closed).
    func recordPinFailure(forHost host: String) {
        let normalizedHost = Self.normalize(host)
        lock.lock()
        pinFailures.insert(normalizedHost)
        lock.unlock()
    }

    /// Consumes the one-shot pin failure signal for `host`.
    ///
    /// - Returns: `true` exactly once after a pin-policy denial for this host; `false`
    ///   otherwise, including after the signal has already been consumed.
    func consumePinFailure(forHost host: String) -> Bool {
        let normalizedHost = Self.normalize(host)
        lock.lock()
        defer { lock.unlock() }
        return pinFailures.remove(normalizedHost) != nil
    }

    // MARK: - Matching

    /// Returns the configured pattern matching a host, if any.
    ///
    /// A wildcard pattern (`*.example.com`) matches exactly one extra label and requires
    /// a dot boundary: `api.example.com` matches; `example.com`, `a.b.example.com` and
    /// `notexample.com` do not. Matching is case-insensitive.
    ///
    /// - Parameter host: The host from the authentication challenge.
    /// - Returns: The matching configured pattern, or `nil` when the host is not pinned.
    func matchedPattern(forHost host: String) -> String? {
        let normalizedHost = Self.normalize(host)

        lock.lock()
        let patterns = configuredPatterns
        lock.unlock()

        if patterns.contains(normalizedHost) {
            return normalizedHost
        }

        for pattern in patterns where pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            guard !suffix.isEmpty, normalizedHost.hasSuffix("." + suffix) else { continue }
            let prefix = normalizedHost.dropLast(suffix.count + 1)
            if !prefix.isEmpty && !prefix.contains(".") {
                return pattern
            }
        }

        return nil
    }

    // MARK: - Policy

    /// Applies the leaf-strict policy to a presented chain.
    ///
    /// This is the pure policy decision used by the authentication challenge handler; it does
    /// not perform chain validation, which must happen via `SecTrustEvaluateWithError` first.
    ///
    /// - Parameters:
    ///   - host: The host being challenged.
    ///   - chain: The certificate chain in leaf-first order.
    /// - Returns: `.allow` only when the leaf pin is in the pinset for the host.
    func decision(forHost host: String, chain: [SecCertificate]) -> AuthorizationDecision {
        guard let pattern = matchedPattern(forHost: host) else {
            return .performDefaultHandling
        }

        lock.lock()
        let inMemoryPins = pinsByPattern[pattern]
        lock.unlock()

        let pins = inMemoryPins ?? storedPins(forPattern: pattern)

        guard let pins, let leaf = chain.first, let leafPin = spkiPin(leaf) else {
            return .deny
        }

        return pins.contains(leafPin) ? .allow : .deny
    }

    /// Reads an unexpired pinset from the persistent store as a lazy fallback.
    private func storedPins(forPattern pattern: String) -> Set<String>? {
        guard let pinset = store?.load(domain: pattern), !pinset.isExpired(at: Date()) else {
            return nil
        }
        return Set(pinset.pins)
    }

    // MARK: - URLSessionDelegate

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let host = challenge.protectionSpace.host

        guard matchedPattern(forHost: host) != nil else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        var evaluationError: CFError?
        guard SecTrustEvaluateWithError(serverTrust, &evaluationError) else {
            let message = evaluationError.map { String(describing: $0) } ?? "unknown error"
            NSLog("[DynamicPinning] ❌ TLS validation failed for \(host): \(message)")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        let chain = certificateChain(serverTrust)

        switch decision(forHost: host, chain: chain) {
        case .allow:
            NSLog("[DynamicPinning] ✅ Leaf pin matched for: \(host)")
            completionHandler(.useCredential, URLCredential(trust: serverTrust))

        case .deny:
            NSLog("[DynamicPinning] ❌ Leaf pin rejected for: \(host)")
            recordPinFailure(forHost: host)
            completionHandler(.cancelAuthenticationChallenge, nil)

        case .performDefaultHandling:
            completionHandler(.performDefaultHandling, nil)
        }
    }

    // MARK: - Normalization

    /// Lowercases a host or pattern and drops any trailing root dot.
    private static func normalize(_ value: String) -> String {
        var normalized = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        return normalized
    }
}
