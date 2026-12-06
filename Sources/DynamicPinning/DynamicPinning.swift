import Foundation

/// The main entry point for the DynamicPinning SDK.
///
/// This class provides the public API for initializing the SDK and creating
/// preconfigured URLSession instances with automatic certificate pinning.
public final class DynamicPinning {
    
    // MARK: - Shared State
    
    /// Thread-safe queue for accessing shared state
    private static let queue = DispatchQueue(label: "com.dynapins.sdk.configuration", attributes: .concurrent)
    
    /// Shared configuration instance (thread-safe)
    private static var _configuration: Configuration?
    
    /// Shared URLSession delegate instance (thread-safe)
    private static var _sessionDelegate: PinningSessionDelegate?

    /// Owns pinset persistence, anti-rollback and refresh gating (thread-safe)
    private static var _lifecycle: PinsetLifecycle?

    /// Optional hook notified of pinning verdicts (thread-safe)
    private static var _observabilityHandler: ((PinningEvent) -> Void)?

    /// Whether observe-only mode is enabled (thread-safe)
    private static var _observeOnly = false

    /// Number of pinset fetches currently running (thread-safe)
    private static var _activeRefreshCount = 0

    /// Completions waiting for the in-flight refresh (thread-safe)
    private static var _refreshWaiters: [(Int, Int) -> Void] = []

    #if DEBUG
    /// Store override used by tests so they never touch the real Keychain.
    private static var _testStore: PinsetStore?

    /// Fallback source override used by tests so they never need a real app bundle.
    private static var _testFallbackSource: FallbackPinsetSource?
    #endif
    
    /// Indicates whether the SDK has been initialized
    private static var isInitialized: Bool {
        return queue.sync { _configuration != nil }
    }
    
    /// Retrieves the current configuration (thread-safe)
    internal static var configuration: Configuration? {
        return queue.sync { _configuration }
    }
    
    /// Retrieves the session delegate (thread-safe)
    private static var sessionDelegate: PinningSessionDelegate? {
        return queue.sync { _sessionDelegate }
    }

    /// Retrieves the pinset lifecycle (thread-safe)
    private static var lifecycle: PinsetLifecycle? {
        return queue.sync { _lifecycle }
    }
    
    // MARK: - Public API
    
    /// Initializes the DynamicPinning SDK with a single signing key.
    ///
    /// This is the original entry point, kept source-compatible. It is equivalent to calling
    /// `initialize(signingPublicKeys:)` with a one-element list.
    ///
    /// - Parameters:
    ///   - signingPublicKey: The ECDSA P-256 public key as a Base64-encoded string (SPKI format) used to verify JWS tokens
    ///   - pinningServiceURL: The URL of the Dynapins fingerprint service
    ///   - domains: Array of domains to pin (e.g., ["api.example.com", "cdn.example.com"])
    ///   - includeBackupPins: Deprecated no-op, kept for source compatibility. The server always
    ///     sends leaf + intermediate pins and only the leaf pin authorizes. Defaults to `false`.
    ///   - completion: Optional completion handler called when initialization finishes (success count, failure count)
    @available(iOS 14.0, macOS 10.15, *)
    public static func initialize(
        signingPublicKey: String,
        pinningServiceURL: URL,
        domains: [String],
        includeBackupPins: Bool = false,
        completion: ((Int, Int) -> Void)? = nil
    ) {
        initialize(
            signingPublicKeys: [signingPublicKey],
            pinningServiceURL: pinningServiceURL,
            domains: domains,
            includeBackupPins: includeBackupPins,
            completion: completion
        )
    }

    /// Initializes the DynamicPinning SDK with one or more signing keys.
    ///
    /// This method must be called once before using any other SDK features.
    /// It will fetch pins for all specified domains asynchronously and configure SPKI pinning.
    ///
    /// **Important**: This method is asynchronous and will not block the calling thread.
    /// Use the completion handler to know when initialization is complete.
    ///
    /// Calling this method multiple times will result in a crash in DEBUG builds
    /// and a warning log in RELEASE builds.
    ///
    /// Passing more than one key lets signing keys rotate: each pinset is verified with the key
    /// whose `kid` (first 8 hex characters of `SHA-256(SPKI DER)`) matches the JWS header. Ship
    /// the next key before the server starts signing with it, then drop the retired key in a
    /// later app release.
    ///
    /// - Parameters:
    ///   - signingPublicKeys: The ECDSA P-256 public keys as Base64-encoded SPKI strings used to
    ///     verify JWS tokens. Order does not matter.
    ///   - pinningServiceURL: The URL of the Dynapins fingerprint service
    ///   - domains: Array of domains to pin (e.g., ["api.example.com", "cdn.example.com"])
    ///   - includeBackupPins: Deprecated no-op, kept for wire/API compatibility. Defaults to `false`.
    ///   - completion: Optional completion handler called when initialization finishes (success count, failure count)
    ///
    /// - Warning: This method must be called exactly once. Multiple calls will cause
    ///            a crash in DEBUG mode or be ignored with a warning in RELEASE mode.
    @available(iOS 14.0, macOS 10.15, *)
    public static func initialize(
        signingPublicKeys: [String],
        pinningServiceURL: URL,
        domains: [String],
        includeBackupPins: Bool = false,
        completion: ((Int, Int) -> Void)? = nil
    ) {
        // Check and set configuration
        var shouldProceed = false
        queue.sync(flags: .barrier) {
            #if DEBUG
            // In DEBUG builds, crash if already initialized
            if _configuration != nil {
                preconditionFailure(
                    "DynamicPinning.initialize() called more than once. " +
                    "The SDK can only be initialized once per app lifecycle."
                )
            }
            #else
            // In RELEASE builds, log and ignore
            if _configuration != nil {
                NSLog("[DynamicPinning] WARNING: initialize() called more than once. Ignoring subsequent call.")
                completion?(0, 0)
                return
            }
            #endif
            
            let configuration = Configuration(
                signingPublicKeys: signingPublicKeys,
                pinningServiceURL: pinningServiceURL,
                domains: domains,
                includeBackupPins: includeBackupPins
            )
            _configuration = configuration

            warnIfServiceHostIsProtected(serviceURL: pinningServiceURL, domains: domains)
            warnIfWildcardDomains(domains)

            // Create the leaf-strict SPKI pinning delegate with configured domains
            let store = makePinsetStore()
            let delegate = PinningSessionDelegate(
                configuredDomains: domains,
                observabilityHandler: _observabilityHandler,
                observeOnly: _observeOnly
            )

            // Wire JWS persistence, re-verification and anti-rollback, then prime the delegate
            // with any cached pinsets whose stored JWS re-verifies so requests can pin before
            // the network fetch completes. Domains with no usable cache are filled from the
            // bundled fallback file before the fetch.
            let lifecycle = PinsetLifecycle(store: store, publicKeys: signingPublicKeys)
            bootstrapCachedPinsets(into: delegate, lifecycle: lifecycle, domains: domains)
            bootstrapFallbackPinsets(
                into: delegate,
                lifecycle: lifecycle,
                configuration: configuration
            )

            _sessionDelegate = delegate
            _lifecycle = lifecycle
            _activeRefreshCount = 1
            
            shouldProceed = true
        }
        
        guard shouldProceed else { return }
        
        // Fetch pins asynchronously; the delegate starts fail-closed until a pinset arrives
        DispatchQueue.global(qos: .userInitiated).async {
            performFetchPinsForAllDomains(completion: completion)
        }
    }
    
    /// Refreshes pins for all configured domains.
    ///
    /// This method fetches fresh pins from the server and updates the pinning delegate.
    /// Use this when you need to handle certificate rotation without restarting the app.
    ///
    /// **Important**: This allows the app to adapt to certificate changes dynamically,
    /// which is the core purpose of this SDK. This method is asynchronous.
    ///
    /// **Thread Safety**: This method is thread-safe and non-blocking.
    ///
    /// # Example
    ///
    /// ```swift
    /// // Refresh pins when app becomes active
    /// NotificationCenter.default.addObserver(forName: UIApplication.didBecomeActiveNotification) {
    ///     DynamicPinning.refreshPins { success, failures in
    ///         print("Refreshed: \(success) succeeded, \(failures) failed")
    ///     }
    /// }
    /// ```
    @available(iOS 14.0, macOS 10.15, *)
    public static func refreshPins(completion: ((Int, Int) -> Void)? = nil) {
        guard isInitialized else {
            NSLog("[DynamicPinning] Cannot refresh pins - SDK not initialized")
            completion?(0, 0)
            return
        }

        // Coalesce every caller (manual refresh, retry after a pin mismatch, session()) into
        // one in-flight fetch. A waiter is completed with the result of that fetch instead of
        // starting a second one.
        guard beginRefresh() else {
            if let completion {
                addRefreshWaiter(completion)
            }
            return
        }

        DispatchQueue.global(qos: .utility).async {
            performFetchPinsForAllDomains(completion: completion)
        }
    }

    /// Installs an optional observability hook for pinning verdicts.
    ///
    /// The handler receives a `PinningEvent` for every connection to a **Configured domain**:
    /// `.success` when the connection is authorized and `.failure` when it is denied (or would
    /// be denied in observe-only mode). Non-configured hosts are never reported.
    ///
    /// Events contain only the normalized host and a coarse reason, never certificate material
    /// or pins.
    ///
    /// - Important: The handler is called **off the delegate queue**, so it must be safe to
    ///   call from any thread. Do not perform blocking work in it.
    /// - Parameter handler: The hook to install, or `nil` to disable reporting.
    @available(iOS 14.0, macOS 10.15, *)
    public static func setObservabilityHandler(_ handler: ((PinningEvent) -> Void)?) {
        var delegate: PinningSessionDelegate?
        queue.sync(flags: .barrier) {
            _observabilityHandler = handler
            delegate = _sessionDelegate
        }
        delegate?.setObservabilityHandler(handler)
    }

    /// Enables or disables observe-only mode. Defaults to `false` (strict, fail-closed).
    ///
    /// In observe-only mode a configured host whose leaf pin does not match is allowed instead
    /// of rejected, and every verdict is reported through the observability hook. A host with
    /// no pinset yet falls back to the platform's TLS handling. TLS validation failures always
    /// cancel, in both modes.
    ///
    /// - Warning: Observe-only **removes protection** and must be used only for a staged
    ///   rollout, never in production. Strict fail-closed is the default for a reason.
    /// - Parameter enabled: `true` to allow connections that would be denied by the pin policy.
    @available(iOS 14.0, macOS 10.15, *)
    public static func setObserveOnly(_ enabled: Bool) {
        var delegate: PinningSessionDelegate?
        queue.sync(flags: .barrier) {
            _observeOnly = enabled
            delegate = _sessionDelegate
        }
        delegate?.setObserveOnly(enabled)
    }

    /// Refreshes pins only when the refresh gate says a refresh is due.
    ///
    /// Called non-blocking from `session()`. A refresh is due when the last successful one is
    /// older than 24 hours or when a configured pinset expires within 14 days.
    internal static func maybeRefresh() {
        guard let config = configuration, let lifecycle = lifecycle else { return }

        DispatchQueue.global(qos: .utility).async {
            guard lifecycle.shouldRefresh(configuredDomains: config.domains) else { return }
            guard beginRefresh() else { return }
            performFetchPinsForAllDomains(completion: nil)
        }
    }

    /// Marks a refresh in flight. Returns `false` when one is already running.
    private static func beginRefresh() -> Bool {
        return queue.sync(flags: .barrier) {
            guard _activeRefreshCount == 0 else { return false }
            _activeRefreshCount = 1
            return true
        }
    }

    /// Queues a completion to run when the in-flight refresh finishes.
    private static func addRefreshWaiter(_ completion: @escaping (Int, Int) -> Void) {
        queue.sync(flags: .barrier) {
            _refreshWaiters.append(completion)
        }
    }

    /// Clears the in-flight marker and completes the caller plus every waiter.
    private static func finishRefresh(
        success: Int,
        failure: Int,
        completion: ((Int, Int) -> Void)?
    ) {
        let waiters = queue.sync(flags: .barrier) { () -> [(Int, Int) -> Void] in
            let pending = _refreshWaiters
            _refreshWaiters.removeAll()
            _activeRefreshCount = 0
            return pending
        }
        completion?(success, failure)
        for waiter in waiters {
            waiter(success, failure)
        }
    }

    /// Fetches pins for all configured domains and updates the pinning delegate.
    /// This is called during initialization and manual refresh.
    @available(iOS 14.0, macOS 10.15, *)
    private static func performFetchPinsForAllDomains(completion: ((Int, Int) -> Void)? = nil) {
        guard let config = configuration, let lifecycle = lifecycle else {
            NSLog("[DynamicPinning] Cannot fetch pins - SDK not initialized")
            finishRefresh(success: 0, failure: 0, completion: completion)
            return
        }

        NSLog("[DynamicPinning] Fetching pins for \(config.domains.count) domain(s)...")

        let networkService = NetworkService(serviceURL: config.pinningServiceURL)
        let cryptoService = CryptoService()
        
        var successCount = 0
        var failureCount = 0
        let counterLock = NSLock()
        let group = DispatchGroup()

        for domain in config.domains {
            group.enter()
            
            networkService.fetchFingerprint(forDomain: domain, includeBackupPins: config.includeBackupPins) { result in
                defer { group.leave() }
                
                switch result {
                case .success(let jwsToken):
                    do {
                        // Verify JWS and extract payload with domain validation
                        let payload = try cryptoService.verifyJWS(
                            jwsString: jwsToken,
                            publicKeys: config.signingPublicKeys,
                            expectedDomain: domain
                        )

                        guard !payload.pins.isEmpty else {
                            counterLock.lock()
                            failureCount += 1
                            counterLock.unlock()
                            NSLog("[DynamicPinning] ⚠️ Empty pinset for \(domain)")
                            return
                        }

                        // Enforce per-domain anti-rollback, persist the signed JWS, then use
                        // the pins we just verified from it.
                        switch lifecycle.accept(
                            domain: domain,
                            jws: jwsToken,
                            receivedIat: payload.iat
                        ) {
                        case .accepted:
                            sessionDelegate?.updatePins(
                                forDomain: domain,
                                pins: payload.pins,
                                expiresAt: Date(timeIntervalSince1970: TimeInterval(payload.exp))
                            )
                            counterLock.lock()
                            successCount += 1
                            counterLock.unlock()
                            NSLog("[DynamicPinning] ✅ Configured pinning for: \(domain)")

                        case .rejectedStaleIat(let stored, let received):
                            counterLock.lock()
                            failureCount += 1
                            counterLock.unlock()
                            NSLog("[DynamicPinning] ⚠️ Rejected stale pinset for \(domain): iat \(received) < \(stored)")
                        }
                    } catch {
                        counterLock.lock()
                        failureCount += 1
                        counterLock.unlock()
                        NSLog("[DynamicPinning] ⚠️ Failed to verify pins for \(domain): \(error)")
                    }
                    
                case .failure(let error):
                    counterLock.lock()
                    failureCount += 1
                    counterLock.unlock()
                    NSLog("[DynamicPinning] ⚠️ Failed to fetch pins for \(domain): \(error)")
                }
            }
        }
        
        group.notify(queue: .main) {
            if successCount > 0 {
                lifecycle.recordRefresh()
            }
            NSLog("[DynamicPinning] Pin refresh complete: \(successCount) succeeded, \(failureCount) failed")
            finishRefresh(success: successCount, failure: failureCount, completion: completion)
        }
    }

    /// Loads every cached pinset whose stored JWS re-verifies into the delegate before the
    /// network fetch. Stored data is never trusted without re-verifying its signature.
    private static func bootstrapCachedPinsets(
        into delegate: PinningSessionDelegate,
        lifecycle: PinsetLifecycle,
        domains: [String]
    ) {
        for domain in domains {
            guard let pinset = lifecycle.verifiedPinset(forDomain: domain) else { continue }
            delegate.updatePins(
                forDomain: domain,
                pins: pinset.pins,
                expiresAt: pinset.expiresAt
            )
        }
    }

    /// Loads verified fallback pinsets for configured domains with no usable Keychain set.
    ///
    /// The bundled fallback is only a cold-start bridge: a valid Keychain pinset always wins.
    /// Each fallback JWS is verified with the normal `CryptoService` path (ES256, `exp`,
    /// `iat` skew and domain). It is applied in memory without consulting the anti-rollback
    /// marker and without overwriting the stored JWS: the bundled token is necessarily older
    /// than any token fetched at runtime, and rejecting it would defeat its offline purpose.
    /// The next successful network refresh still wins on `iat` and replaces the stored set.
    /// Any failure leaves the domain unpinned (fail-closed).
    private static func bootstrapFallbackPinsets(
        into delegate: PinningSessionDelegate,
        lifecycle: PinsetLifecycle,
        configuration: Configuration
    ) {
        let source = makeFallbackSource()
        let cryptoService = CryptoService()

        for domain in configuration.domains {
            // Keychain wins: never replace a pinset whose stored JWS still verifies.
            guard lifecycle.verifiedPinset(forDomain: domain) == nil else { continue }
            guard let jws = source.jws(forDomain: domain) else { continue }

            do {
                let payload = try cryptoService.verifyJWS(
                    jwsString: jws,
                    publicKeys: configuration.signingPublicKeys,
                    expectedDomain: domain
                )

                guard !payload.pins.isEmpty else {
                    NSLog("[DynamicPinning] ⚠️ Empty fallback pinset for \(domain)")
                    continue
                }

                delegate.updatePins(
                    forDomain: domain,
                    pins: payload.pins,
                    expiresAt: Date(timeIntervalSince1970: TimeInterval(payload.exp))
                )
                NSLog("[DynamicPinning] ✅ Bootstrapped fallback pinning for: \(domain)")
            } catch {
                // Fail closed: the domain stays unpinned and requests to it are rejected.
                NSLog("[DynamicPinning] ⚠️ Rejected fallback pinset for \(domain): \(error)")
            }
        }
    }

    /// Returns the bundled fallback source, or the test override when one is installed.
    private static func makeFallbackSource() -> FallbackPinsetSource {
        #if DEBUG
        if let source = _testFallbackSource {
            return source
        }
        #endif
        return BundledFallbackPinsetSource()
    }

    /// Returns the Keychain store, or the test override when one is installed.
    private static func makePinsetStore() -> PinsetStore {
        #if DEBUG
        if let store = _testStore {
            return store
        }
        #endif
        return KeychainPinsetStore()
    }

    /// Warns when the pinning service shares a host with a protected domain: TLS connection
    /// reuse (HTTP/2 coalescing, keep-alive) could let a request skip the pinning challenge.
    private static func warnIfServiceHostIsProtected(serviceURL: URL, domains: [String]) {
        guard let host = serviceURL.host?.lowercased() else { return }
        for pattern in domains {
            let normalizedPattern = pattern.lowercased()
            let matches: Bool
            if normalizedPattern.hasPrefix("*.") {
                let suffix = String(normalizedPattern.dropFirst(2))
                matches = host == suffix || host.hasSuffix("." + suffix)
            } else {
                matches = host == normalizedPattern
            }
            if matches {
                NSLog("[DynamicPinning] ⚠️ pinningServiceURL host '\(host)' is also a protected " +
                      "domain '\(pattern)'. Use a separate domain so TLS connection reuse cannot " +
                      "bypass pinning.")
                return
            }
        }
    }

    /// Warns when a configured domain is a wildcard. Pins are fetched for a concrete host, so a
    /// wildcard entry cannot be resolved into a pin set; list every host the app actually calls.
    private static func warnIfWildcardDomains(_ domains: [String]) {
        for domain in domains {
            let normalized = domain.trimmingCharacters(in: .whitespaces).lowercased()
            if normalized.hasPrefix("*.") {
                NSLog("[DynamicPinning] ⚠️ cannot fetch pins for wildcard domain '\(domain)'; " +
                      "configure concrete hosts instead")
            }
        }
    }

    /// Returns a URLSession with automatic pin refresh on a leaf pin mismatch.
    ///
    /// This session automatically handles certificate rotation by:
    /// 1. Validating server certificates against the configured SPKI pins
    /// 2. Detecting a pin-policy denial via the delegate's one-shot signal
    /// 3. Refreshing pins from the server and retrying once
    ///
    /// A user-cancelled request (also `-999`) carries no pin-failure signal and is surfaced
    /// to the caller unchanged. The session also checks whether a background refresh is due.
    ///
    /// This enables **zero-downtime certificate rotation** without app restart.
    ///
    /// - Returns: A PinningURLSession configured with leaf-strict SPKI pinning
    ///
    /// - Precondition: The SDK must be initialized before calling this method.
    ///                 Call `initialize(publicKey:serviceURL:domains:)` first.
    @available(iOS 14.0, macOS 10.15, *)
    public static func session() -> PinningURLSession {
        guard let delegate = sessionDelegate else {
            preconditionFailure(
                "DynamicPinning.session() called before initialize(). " +
                "You must call initialize(publicKey:serviceURL:domains:) first."
            )
        }

        // Opportunistically refresh stale or soon-to-expire pinsets, off the caller's thread.
        maybeRefresh()
        
        // Create URLSession with our SPKI pinning delegate for explicit SSL validation
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        
        let urlSession = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        
        // Retry only when the delegate reports a genuine pin-policy denial for this host.
        return PinningURLSession(
            session: urlSession,
            pinFailureSignal: { host in delegate.consumePinFailure(forHost: host) }
        )
    }
    
    // Prevent instantiation
    private init() {}
    
    // MARK: - Testing Support
    
    #if DEBUG
    /// Resets the SDK state for testing purposes only.
    ///
    /// - Warning: This method is only available in DEBUG builds and should only be used in tests.
    internal static func resetForTesting() {
        queue.sync(flags: .barrier) {
            _configuration = nil
            _sessionDelegate = nil
            _lifecycle = nil
            _activeRefreshCount = 0
            _refreshWaiters.removeAll()
            _observabilityHandler = nil
            _observeOnly = false
            _testStore = InMemoryPinsetStore()
            _testFallbackSource = nil
        }
        UserDefaults.standard.removeObject(forKey: PinsetLifecycle.lastRefreshDefaultsKey)
    }

    /// Installs an in-memory store for tests before `initialize`.
    internal static func installStoreForTesting(_ store: PinsetStore) {
        queue.sync(flags: .barrier) {
            _testStore = store
        }
    }

    /// Installs a fallback source for tests before `initialize`.
    internal static func installFallbackSourceForTesting(_ source: FallbackPinsetSource) {
        queue.sync(flags: .barrier) {
            _testFallbackSource = source
        }
    }

    /// The live delegate, exposed for lifecycle tests.
    internal static var delegateForTesting: PinningSessionDelegate? {
        return sessionDelegate
    }
    #endif
}
