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
/// Pinsets are keyed by the configured domain or wildcard pattern, so a pinset stored for one
/// configured domain can never authorize another one.
///
/// An intermediate certificate pin never authorizes a connection on its own.
///
/// In observe-only mode a configured host that would be denied is allowed instead, and the
/// verdict is reported through the observability hook. TLS validation failures always cancel,
/// in both modes. Observe-only removes protection and is meant for staged rollout only.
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

    /// The detailed policy outcome, including the reason a configured host was denied.
    enum AuthorizationOutcome: Equatable {
        /// The leaf pin is in the pinset.
        case allow
        /// The host is configured but must be denied for `reason`.
        case deny(reason: PinningFailureReason)
        /// The host is not configured for pinning; use normal TLS validation.
        case performDefaultHandling
    }

    /// Serializes access to the configured patterns and pinsets.
    private let lock = NSLock()

    /// Serial queue used to invoke the observability handler off the delegate queue.
    private let observabilityQueue = DispatchQueue(
        label: "com.dynapins.sdk.observability",
        qos: .utility
    )

    /// Domain patterns the app asked to pin. Hosts matching these are fail-closed.
    private var configuredPatterns: Set<String>

    /// Verified pinsets keyed by their (normalized) domain or wildcard pattern.
    ///
    /// Only pins that were verified in this process (or re-verified from a stored JWS by
    /// `PinsetLifecycle`) are ever placed here. There is deliberately no unverified store
    /// fallback: a host without a verified pinset fails closed.
    private struct PinnedPins {
        let pins: Set<String>
        let expiresAt: Date
    }

    private var pinsByPattern: [String: PinnedPins] = [:]

    /// Clock used to expire in-memory pinsets. Overridable in tests.
    var now: () -> Date = Date.init

    /// Optional observability hook. Guarded by `lock`; invoked outside it.
    private var observabilityHandler: ((PinningEvent) -> Void)?

    /// When `true`, configured hosts that would be denied are allowed. Guarded by `lock`.
    private var observeOnlyMode = false

    /// Runs the platform TLS validation. Overridable so tests can exercise the policy
    /// without depending on the fixture PKI's trust settings.
    var trustEvaluator: (SecTrust) -> Bool = { SecTrustEvaluateWithError($0, nil) }

    /// Hosts whose last authorization attempt was denied by the pin policy.
    ///
    /// This is a one-shot signal consumed by `PinningURLSession` so a true leaf mismatch
    /// triggers a refresh while a user-cancelled request (also `-999`) does not.
    private var pinFailures: Set<String> = []

    /// Creates a delegate for the given configured domains.
    ///
    /// - Parameters:
    ///   - configuredDomains: Domains and wildcard patterns that must be pinned.
    ///   - observabilityHandler: Optional hook notified of every verdict for a configured host.
    ///   - observeOnly: When `true`, pin-policy denials are reported but not enforced.
    init(
        configuredDomains: [String],
        observabilityHandler: ((PinningEvent) -> Void)? = nil,
        observeOnly: Bool = false
    ) {
        self.configuredPatterns = Set(configuredDomains.map(Self.normalize))
        self.observabilityHandler = observabilityHandler
        #if DEBUG
        self.observeOnlyMode = observeOnly
        #else
        // Observe-only removes protection; never allow it in release builds.
        self.observeOnlyMode = false
        #endif
        super.init()
    }

    // MARK: - Observability

    /// Replaces the observability hook.
    ///
    /// The handler is invoked **off the delegate queue** for every verdict on a configured
    /// host. Passing `nil` disables reporting.
    func setObservabilityHandler(_ handler: ((PinningEvent) -> Void)?) {
        lock.lock()
        observabilityHandler = handler
        lock.unlock()
    }

    /// Enables or disables observe-only mode.
    ///
    /// Observe-only removes protection: a configured host whose leaf pin does not match is
    /// allowed instead of rejected. Use it only for a staged rollout, never in production.
    func setObserveOnly(_ enabled: Bool) {
        #if DEBUG
        lock.lock()
        observeOnlyMode = enabled
        lock.unlock()
        #else
        NSLog("[DynamicPinning] observe-only is a DEBUG-only mode; ignoring in release.")
        #endif
    }

    /// Reports an event to the current hook, if any.
    ///
    /// The handler is copied under the lock and invoked asynchronously on a private serial
    /// queue, so it never runs on the delegate queue and cannot block or deadlock it.
    private func report(_ event: PinningEvent) {
        lock.lock()
        let handler = observabilityHandler
        lock.unlock()
        guard let handler else { return }
        observabilityQueue.async {
            handler(event)
        }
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
    ///   - expiresAt: The moment after which these pins must no longer authorize a connection.
    func updatePins(forDomain domain: String, pins: [String], expiresAt: Date = .distantFuture) {
        guard !pins.isEmpty else {
            NSLog("[DynamicPinning] Ignoring empty pinset for: \(domain)")
            return
        }
        let pattern = Self.normalize(domain)
        lock.lock()
        pinsByPattern[pattern] = PinnedPins(pins: Set(pins), expiresAt: expiresAt)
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
        switch outcome(forHost: host, chain: chain) {
        case .allow:
            return .allow
        case .deny:
            return .deny
        case .performDefaultHandling:
            return .performDefaultHandling
        }
    }

    /// Applies the leaf-strict policy and explains a denial.
    ///
    /// A missing pinset is reported separately from a leaf pin mismatch so callers can log
    /// and observe the difference without exposing any certificate material.
    ///
    /// - Parameters:
    ///   - host: The host being challenged.
    ///   - chain: The certificate chain in leaf-first order.
    /// - Returns: The detailed policy outcome for this host.
    func outcome(forHost host: String, chain: [SecCertificate]) -> AuthorizationOutcome {
        guard let pattern = matchedPattern(forHost: host) else {
            return .performDefaultHandling
        }

        lock.lock()
        let pinned = pinsByPattern[pattern]
        lock.unlock()

        // An expired pinset must not authorize anything, even in a long-running process
        // that never reloads from the Keychain.
        guard let pinned, !pinned.pins.isEmpty, pinned.expiresAt > now() else {
            return .deny(reason: .noPinset)
        }

        guard let leaf = chain.first, let leafPin = spkiPin(leaf) else {
            return .deny(reason: .pinMismatch)
        }

        return pinned.pins.contains(leafPin) ? .allow : .deny(reason: .pinMismatch)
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

        handleServerTrust(
            forHost: challenge.protectionSpace.host,
            serverTrust: serverTrust,
            completionHandler: completionHandler
        )
    }

    /// Applies TLS validation and the pinning policy to a server-trust challenge.
    ///
    /// Split out from the `URLSessionDelegate` callback so the policy can be tested without a
    /// live connection.
    ///
    /// - Parameters:
    ///   - host: The challenged host.
    ///   - serverTrust: The trust object presented by the server.
    ///   - completionHandler: The challenge disposition to apply.
    func handleServerTrust(
        forHost host: String,
        serverTrust: SecTrust,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard matchedPattern(forHost: host) != nil else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let normalizedHost = Self.normalize(host)

        // Pin the SSL policy to this host so SecTrustEvaluateWithError also enforces the
        // hostname, not just the chain (defense-in-depth against cross-host cert confusion).
        let sslPolicy = SecPolicyCreateSSL(true, host as CFString)
        _ = SecTrustSetPolicies(serverTrust, sslPolicy)

        // TLS validation (chain, hostname, expiry) is never bypassed, not even in
        // observe-only mode: a connection that fails it must always be cancelled.
        guard trustEvaluator(serverTrust) else {
            NSLog("[DynamicPinning] ❌ TLS validation failed for \(host)")
            report(.failure(host: normalizedHost, reason: .tlsFailure))
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        let chain = certificateChain(serverTrust)

        switch outcome(forHost: host, chain: chain) {
        case .allow:
            NSLog("[DynamicPinning] ✅ Leaf pin matched for: \(host)")
            report(.success(host: normalizedHost))
            completionHandler(.useCredential, URLCredential(trust: serverTrust))

        case .deny(let reason):
            NSLog("[DynamicPinning] ❌ Leaf pin rejected for: \(host) (\(reason))")
            report(.failure(host: normalizedHost, reason: reason))

            if isObserveOnly() {
                // Observe-only removes protection: proceed as if the pin had matched. A missing
                // pinset has nothing to pin against, so defer to the platform's TLS handling.
                switch reason {
                case .pinMismatch:
                    completionHandler(.useCredential, URLCredential(trust: serverTrust))
                case .noPinset, .tlsFailure:
                    completionHandler(.performDefaultHandling, nil)
                }
            } else {
                // Fail closed and signal a refresh opportunity to `PinningURLSession`.
                recordPinFailure(forHost: host)
                completionHandler(.cancelAuthenticationChallenge, nil)
            }

        case .performDefaultHandling:
            completionHandler(.performDefaultHandling, nil)
        }
    }

    /// Reads the current observe-only flag.
    private func isObserveOnly() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return observeOnlyMode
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
