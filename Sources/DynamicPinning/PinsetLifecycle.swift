import Foundation

/// Applies verified **Pinsets** to local persistence and decides when a refresh is due.
///
/// Persistence only ever holds the signed JWS; every read re-verifies the ES256 signature and
/// claims against the configured trust anchor before any pin is trusted. This is what stops a
/// Keychain writer from injecting pins without the signing key.
///
/// Two rules live here:
/// - **Anti-rollback**: a pinset whose `iat` is older than the last *verified* one for the same
///   configured domain is rejected. The stored `iat` is kept even after the pinset expires.
/// - **Refresh gating**: refresh daily and when a configured pinset is close to `exp`.
final class PinsetLifecycle {

    /// The result of applying a verified pinset.
    enum Acceptance: Equatable {
        /// The pinset is at least as new as the stored marker and was persisted.
        case accepted
        /// The pinset is older than the stored marker and must not be used.
        case rejectedStaleIat(stored: Int, received: Int)
    }

    /// UserDefaults key holding the last successful refresh, as Unix epoch seconds.
    static let lastRefreshDefaultsKey = "com.dynapins.sdk.pinsets.lastRefresh"

    /// How long a successful refresh stays fresh.
    static let defaultRefreshInterval: TimeInterval = 24 * 60 * 60

    /// How close to expiry a pinset may get before a refresh is due.
    static let defaultExpiryRefreshWindow: TimeInterval = 14 * 24 * 60 * 60

    private let store: PinsetStore
    /// The ES256 signing public keys (SPKI, Base64) trusted for every load.
    ///
    /// A list rather than a single key so a rotated signing key can be trusted before the old one
    /// is retired; the pinset's `kid` selects which key must verify it.
    private let publicKeys: [String]
    /// Verifies stored JWS tokens, with the same injectable clock as the lifecycle.
    private let cryptoService: CryptoService
    private let defaults: UserDefaults
    private let now: () -> Date
    private let refreshInterval: TimeInterval
    private let expiryRefreshWindow: TimeInterval

    /// - Parameters:
    ///   - store: Persistence for signed pinsets.
    ///   - publicKeys: The ES256 signing public keys (SPKI, Base64) stored pinsets may verify
    ///     against. The JWS `kid` selects the key that must verify.
    ///   - defaults: Source of the persisted last-refresh timestamp.
    ///   - now: Injectable clock.
    ///   - refreshInterval: Time after which a successful refresh is considered stale.
    ///   - expiryRefreshWindow: Refresh early when a pinset expires within this window.
    init(
        store: PinsetStore,
        publicKeys: [String],
        defaults: UserDefaults = .standard,
        now: @escaping () -> Date = Date.init,
        refreshInterval: TimeInterval = PinsetLifecycle.defaultRefreshInterval,
        expiryRefreshWindow: TimeInterval = PinsetLifecycle.defaultExpiryRefreshWindow
    ) {
        self.store = store
        self.publicKeys = publicKeys
        self.defaults = defaults
        self.now = now
        self.cryptoService = CryptoService(currentTimestamp: { Int(now().timeIntervalSince1970) })
        self.refreshInterval = refreshInterval
        self.expiryRefreshWindow = expiryRefreshWindow
    }

    // MARK: - Loading

    /// Loads the stored JWS for `domain` and re-verifies it before trusting its pins.
    ///
    /// Returns a `Pinset` only when the signature, algorithm, `exp`, `iat` skew and domain all
    /// validate and the pinset is not expired. Any other outcome returns `nil`, so stored but
    /// unverified data can never authorize a connection.
    ///
    /// Entries that fail verification (forged signature, wrong domain, malformed token) are
    /// deleted. Genuinely signed but expired pinsets are kept so their `iat` keeps blocking
    /// older replayed sets.
    func verifiedPinset(forDomain domain: String) -> Pinset? {
        let key = normalizedPinsetDomain(domain)
        guard let stored = store.load(domain: key) else {
            return nil
        }

        do {
            let payload = try cryptoService.verifyJWS(
                jwsString: stored.jws,
                publicKeys: publicKeys,
                expectedDomain: key
            )

            guard !payload.pins.isEmpty else {
                store.delete(domain: key)
                return nil
            }

            let pinset = Pinset(
                domain: key,
                pins: payload.pins,
                expiresAt: Date(timeIntervalSince1970: TimeInterval(payload.exp)),
                iat: payload.iat
            )

            guard !pinset.isExpired(at: now()) else {
                return nil
            }
            return pinset
        } catch {
            discardIfTampered(stored, error: error)
            return nil
        }
    }

    /// The last **verified** issue time for `domain`, even when its pinset has expired.
    ///
    /// A stored entry whose JWS does not verify (for example one injected by someone with
    /// Keychain-write access but without the signing key) yields `nil`, so it cannot forge a
    /// high anti-rollback marker.
    func lastVerifiedIat(forDomain domain: String) -> Int? {
        let key = normalizedPinsetDomain(domain)
        guard let stored = store.load(domain: key),
              let payload = try? cryptoService.verifyJWS(
                jwsString: stored.jws,
                publicKeys: publicKeys,
                expectedDomain: key,
                allowExpired: true
              ) else {
            return nil
        }
        return payload.iat
    }

    // MARK: - Anti-rollback

    /// Persists a verified JWS unless its `iat` is older than the last verified marker.
    ///
    /// Equal `iat` values are accepted so a reissued set with the same issue time still
    /// refreshes its pins and expiry.
    func accept(domain: String, jws: String, receivedIat: Int) -> Acceptance {
        let key = normalizedPinsetDomain(domain)

        if let storedIat = lastVerifiedIat(forDomain: key), receivedIat < storedIat {
            return .rejectedStaleIat(stored: storedIat, received: receivedIat)
        }

        store.save(domain: key, jws: jws)
        return .accepted
    }

    // MARK: - Refresh gating

    /// Whether a refresh is due now.
    ///
    /// True when there has never been a successful refresh, when the last one is older than
    /// `refreshInterval`, or when any configured pinset is missing, expired, unverifiable, or
    /// close to expiry. The "close" window scales with the token lifetime (a third of it,
    /// capped at `expiryRefreshWindow` and floored at one minute), so short-lived server tokens
    /// do not schedule a fetch on every `session()` call.
    ///
    /// - Parameters:
    ///   - configuredDomains: Domains the app asked to pin.
    ///   - date: Override for the current time, used by tests.
    func shouldRefresh(configuredDomains: [String], now date: Date? = nil) -> Bool {
        let current = date ?? now()

        if let lastRefresh = lastRefresh, current.timeIntervalSince(lastRefresh) < refreshInterval {
            for domain in configuredDomains {
                guard let pinset = verifiedPinset(forDomain: domain) else {
                    return true
                }
                let lifetime = max(1, pinset.expiresAt.timeIntervalSince1970 - Double(pinset.iat))
                let window = min(expiryRefreshWindow, max(60, lifetime / 3))
                let remaining = pinset.expiresAt.timeIntervalSince(current)
                if remaining <= window {
                    return true
                }
            }
            return false
        }

        return true
    }

    /// Performs `refresh` with the current state when a refresh is due.
    ///
    /// This is the clock-injectable core of `DynamicPinning.maybeRefresh()`.
    @discardableResult
    func maybeRefresh(
        configuredDomains: [String],
        now date: Date? = nil,
        perform refresh: () -> Void
    ) -> Bool {
        guard shouldRefresh(configuredDomains: configuredDomains, now: date) else {
            return false
        }
        refresh()
        return true
    }

    /// The moment of the last successful refresh, if any has been recorded.
    var lastRefresh: Date? {
        guard defaults.object(forKey: Self.lastRefreshDefaultsKey) != nil else {
            return nil
        }
        return Date(timeIntervalSince1970: defaults.double(forKey: Self.lastRefreshDefaultsKey))
    }

    /// Records a successful refresh at the current time.
    func recordRefresh(at date: Date? = nil) {
        defaults.set((date ?? now()).timeIntervalSince1970, forKey: Self.lastRefreshDefaultsKey)
    }

    // MARK: - Helpers

    /// Deletes an entry whose signature/claims do not verify, while preserving a genuinely
    /// signed pinset whose only problem is that it has expired (or has a future-skewed `iat`):
    /// those still carry a trustworthy anti-rollback marker.
    private func discardIfTampered(_ stored: StoredPinset, error: Error) {
        guard let cryptoError = error as? CryptoService.CryptoError else {
            store.delete(domain: stored.domain)
            return
        }
        switch cryptoError {
        case .tokenExpired, .invalidTimestamp:
            // Genuinely signed but expired (or skew-forward) sets still carry a trustworthy
            // anti-rollback marker, so keep them.
            return
        default:
            store.delete(domain: stored.domain)
        }
    }
}
