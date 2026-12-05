import Foundation

/// Applies verified **Pinsets** to local persistence and decides when a refresh is due.
///
/// Two rules live here:
/// - **Anti-rollback**: a pinset whose `iat` is older than the last trusted one for the same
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
    private let defaults: UserDefaults
    private let now: () -> Date
    private let refreshInterval: TimeInterval
    private let expiryRefreshWindow: TimeInterval

    /// - Parameters:
    ///   - store: Persistence for verified pinsets.
    ///   - defaults: Source of the persisted last-refresh timestamp.
    ///   - now: Injectable clock.
    ///   - refreshInterval: Time after which a successful refresh is considered stale.
    ///   - expiryRefreshWindow: Refresh early when a pinset expires within this window.
    init(
        store: PinsetStore,
        defaults: UserDefaults = .standard,
        now: @escaping () -> Date = Date.init,
        refreshInterval: TimeInterval = PinsetLifecycle.defaultRefreshInterval,
        expiryRefreshWindow: TimeInterval = PinsetLifecycle.defaultExpiryRefreshWindow
    ) {
        self.store = store
        self.defaults = defaults
        self.now = now
        self.refreshInterval = refreshInterval
        self.expiryRefreshWindow = expiryRefreshWindow
    }

    // MARK: - Loading

    /// The stored pinset for `domain` when it is still valid at the current time.
    ///
    /// Expired pinsets are never returned here, but they remain in the store so their `iat`
    /// keeps blocking older replayed sets.
    func usablePinset(forDomain domain: String) -> Pinset? {
        guard let pinset = store.load(domain: domain), !pinset.isExpired(at: now()) else {
            return nil
        }
        return pinset
    }

    /// The last trusted issue time for `domain`, even when its pinset has expired.
    func lastIat(forDomain domain: String) -> Int? {
        return store.lastIat(domain: domain)
    }

    // MARK: - Anti-rollback

    /// Persists a verified pinset unless its `iat` is older than the stored marker.
    ///
    /// Equal `iat` values are accepted so a reissued set with the same issue time still
    /// refreshes its pins and expiry.
    func accept(domain: String, pins: [String], iat: Int, expiresAt: Date) -> Acceptance {
        if let storedIat = store.lastIat(domain: domain), iat < storedIat {
            return .rejectedStaleIat(stored: storedIat, received: iat)
        }

        store.save(domain: domain, pins: pins, expiresAt: expiresAt, iat: iat)
        return .accepted
    }

    // MARK: - Refresh gating

    /// Whether a refresh is due now.
    ///
    /// True when there has never been a successful refresh, when the last one is older than
    /// `refreshInterval`, or when any configured pinset is missing, expired, or expires within
    /// `expiryRefreshWindow`.
    ///
    /// - Parameters:
    ///   - configuredDomains: Domains the app asked to pin.
    ///   - date: Override for the current time, used by tests.
    func shouldRefresh(configuredDomains: [String], now date: Date? = nil) -> Bool {
        let current = date ?? now()

        if let lastRefresh = lastRefresh, current.timeIntervalSince(lastRefresh) < refreshInterval {
            for domain in configuredDomains {
                guard let pinset = store.load(domain: domain) else {
                    return true
                }
                if pinset.expiresAt <= current ||
                    pinset.expiresAt.timeIntervalSince(current) <= expiryRefreshWindow {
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
}
