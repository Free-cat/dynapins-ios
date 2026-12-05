@testable import DynamicPinning
import XCTest

/// Tests for per-domain anti-rollback and refresh gating.
final class PinsetLifecycleTests: XCTestCase {

    private let suiteName = "com.dynapins.tests.pinset-lifecycle"
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private var store: InMemoryPinsetStore!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        store = InMemoryPinsetStore()
        defaults = UserDefaults(suiteName: suiteName)
        defaults.removePersistentDomain(forName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        defaults = nil
        store = nil
        super.tearDown()
    }

    private func makeLifecycle() -> PinsetLifecycle {
        return PinsetLifecycle(store: store, defaults: defaults, now: { [now] in now })
    }

    // MARK: - Anti-rollback

    func testLowerIatIsRejected() {
        let lifecycle = makeLifecycle()

        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", pins: ["pin-1"], iat: 100, expiresAt: now),
            .accepted
        )
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", pins: ["pin-2"], iat: 99, expiresAt: now),
            .rejectedStaleIat(stored: 100, received: 99)
        )

        XCTAssertEqual(store.load(domain: "api.example.com")?.pins, ["pin-1"], "A stale set must not replace the trusted pins")
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), 100)
    }

    func testEqualIatIsAccepted() {
        let lifecycle = makeLifecycle()

        lifecycle.accept(domain: "api.example.com", pins: ["pin-1"], iat: 100, expiresAt: now)
        let result = lifecycle.accept(
            domain: "api.example.com",
            pins: ["pin-2"],
            iat: 100,
            expiresAt: now.addingTimeInterval(3_600)
        )

        XCTAssertEqual(result, .accepted)
        XCTAssertEqual(store.load(domain: "api.example.com")?.pins, ["pin-2"])
    }

    func testHigherIatIsAccepted() {
        let lifecycle = makeLifecycle()

        lifecycle.accept(domain: "api.example.com", pins: ["pin-1"], iat: 100, expiresAt: now)
        let result = lifecycle.accept(
            domain: "api.example.com",
            pins: ["pin-2"],
            iat: 101,
            expiresAt: now.addingTimeInterval(3_600)
        )

        XCTAssertEqual(result, .accepted)
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), 101)
    }

    func testAntiRollbackIsIndependentPerDomain() {
        let lifecycle = makeLifecycle()

        lifecycle.accept(domain: "api.example.com", pins: ["a"], iat: 200, expiresAt: now)
        lifecycle.accept(domain: "cdn.example.com", pins: ["b"], iat: 100, expiresAt: now)

        XCTAssertEqual(
            lifecycle.accept(domain: "cdn.example.com", pins: ["b2"], iat: 150, expiresAt: now),
            .accepted,
            "A domain with a lower marker must still accept a newer set"
        )
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", pins: ["a2"], iat: 150, expiresAt: now),
            .rejectedStaleIat(stored: 200, received: 150),
            "Markers must not leak between domains"
        )
    }

    func testMarkerSurvivesExpiry() {
        let lifecycle = makeLifecycle()
        let expiredAt = now.addingTimeInterval(-60)

        store.save(domain: "api.example.com", pins: ["old"], expiresAt: expiredAt, iat: 100)

        XCTAssertNotNil(store.load(domain: "api.example.com"), "Expiry must not delete the stored entry")
        XCTAssertNil(lifecycle.usablePinset(forDomain: "api.example.com"), "Expired pins must not be used")
        XCTAssertEqual(lifecycle.lastIat(forDomain: "api.example.com"), 100, "The marker survives expiry")

        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", pins: ["replay"], iat: 99, expiresAt: now),
            .rejectedStaleIat(stored: 100, received: 99),
            "A replayed older set must be rejected even after expiry"
        )
        XCTAssertEqual(store.load(domain: "api.example.com")?.pins, ["old"])
    }

    func testUsablePinsetReturnsUnexpiredEntry() {
        let lifecycle = makeLifecycle()
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(60), iat: 100)

        let pinset = lifecycle.usablePinset(forDomain: "api.example.com")

        XCTAssertEqual(pinset?.pins, ["pin"])
        XCTAssertEqual(pinset?.iat, 100)
    }

    // MARK: - Refresh gating

    func testMaybeRefreshRunsWithoutAnyRecordedRefresh() {
        let lifecycle = makeLifecycle()
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(90 * 24 * 60 * 60), iat: 1)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertTrue(triggered)
        XCTAssertEqual(refreshCount, 1)
    }

    func testNoRefreshWhenFreshAndFarFromExpiry() {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(30 * 24 * 60 * 60), iat: 1)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertFalse(triggered)
        XCTAssertEqual(refreshCount, 0)
    }

    func testRefreshWhenLastRefreshIsOlderThanOneDay() {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now.addingTimeInterval(-25 * 60 * 60))
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(30 * 24 * 60 * 60), iat: 1)

        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testNoRefreshJustUnderOneDay() {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now.addingTimeInterval(-23 * 60 * 60))
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(30 * 24 * 60 * 60), iat: 1)

        XCTAssertFalse(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testRefreshWhenPinsetExpiresWithinTwoWeeks() {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(10 * 24 * 60 * 60), iat: 1)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertTrue(triggered, "A pinset expiring inside the window must trigger a refresh")
        XCTAssertEqual(refreshCount, 1)
    }

    func testRefreshWhenAnyConfiguredPinsetIsExpiredOrMissing() {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(30 * 24 * 60 * 60), iat: 1)
        store.save(domain: "cdn.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(-1), iat: 1)

        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com", "cdn.example.com"], now: now))
        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com", "missing.example.com"], now: now))
        XCTAssertFalse(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testRefreshTimestampPersistsAcrossLifecycleInstances() {
        let first = makeLifecycle()
        first.recordRefresh(at: now)
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now.addingTimeInterval(30 * 24 * 60 * 60), iat: 1)

        let second = makeLifecycle()
        XCTAssertEqual(second.lastRefresh, now)
        XCTAssertFalse(second.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }
}
