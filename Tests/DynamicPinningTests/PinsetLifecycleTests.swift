@testable import DynamicPinning
import CryptoKit
import XCTest

/// Tests for JWS re-verification, per-domain anti-rollback and refresh gating.
final class PinsetLifecycleTests: XCTestCase {

    private let suiteName = "com.dynapins.tests.pinset-lifecycle"
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private var store: InMemoryPinsetStore!
    private var defaults: UserDefaults!
    private var keys: JWSTestHelper.TestKeyPair!

    private var nowEpoch: Int { Int(now.timeIntervalSince1970) }

    override func setUp() {
        super.setUp()
        store = InMemoryPinsetStore()
        defaults = UserDefaults(suiteName: suiteName)
        defaults.removePersistentDomain(forName: suiteName)
        keys = JWSTestHelper.generateKeyPair()
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        defaults = nil
        store = nil
        keys = nil
        super.tearDown()
    }

    private func makeLifecycle(publicKeys: [String]? = nil) -> PinsetLifecycle {
        return PinsetLifecycle(
            store: store,
            publicKeys: publicKeys ?? [keys.publicKeyBase64],
            defaults: defaults,
            now: { [now] in now }
        )
    }

    @discardableResult
    private func makeJWS(
        domain: String = "api.example.com",
        pins: [String],
        iat: Int,
        exp: Int,
        key: P256.Signing.PrivateKey? = nil,
        kid: String? = nil
    ) throws -> String {
        return try JWSTestHelper.createSignedFingerprint(
            domain: domain,
            pins: pins,
            privateKey: key ?? keys.privateKey,
            iat: iat,
            exp: exp,
            kid: kid
        )
    }

    // MARK: - Re-verification on load

    func testGenuineStoredJWSIsVerifiedAndUsed() throws {
        let lifecycle = makeLifecycle()
        let jws = try makeJWS(pins: ["leaf-pin"], iat: nowEpoch - 30, exp: nowEpoch + 3_600)
        store.save(domain: "api.example.com", jws: jws)

        let pinset = lifecycle.verifiedPinset(forDomain: "api.example.com")

        XCTAssertEqual(pinset?.domain, "api.example.com")
        XCTAssertEqual(pinset?.pins, ["leaf-pin"])
        XCTAssertEqual(pinset?.iat, nowEpoch - 30)
        XCTAssertEqual(pinset?.expiresAt, Date(timeIntervalSince1970: TimeInterval(nowEpoch + 3_600)))
    }

    func testTamperedStoredJWSIsRejectedAndNotUsed() throws {
        let lifecycle = makeLifecycle()
        let genuine = try makeJWS(pins: ["leaf-pin"], iat: nowEpoch - 30, exp: nowEpoch + 3_600)

        var tampered = genuine
        let parts = tampered.split(separator: ".", omittingEmptySubsequences: false)
        XCTAssertEqual(parts.count, 3)
        var payload = String(parts[1])
        let first = payload.removeFirst()
        payload = (first == "A" ? "B" : "A") + payload
        tampered = "\(parts[0]).\(payload).\(parts[2])"
        store.save(domain: "api.example.com", jws: tampered)

        XCTAssertNil(lifecycle.verifiedPinset(forDomain: "api.example.com"), "A tampered signature must not authorize")
        XCTAssertNil(lifecycle.lastVerifiedIat(forDomain: "api.example.com"))
        XCTAssertNil(store.load(domain: "api.example.com"), "An entry that fails verification is discarded")
    }

    func testInjectedJWSFromAnotherKeyIsRejected() throws {
        let lifecycle = makeLifecycle()
        let attacker = JWSTestHelper.generateKeyPair()
        let injected = try makeJWS(
            pins: ["attacker-pin"],
            iat: nowEpoch - 30,
            exp: nowEpoch + 3_600,
            key: attacker.privateKey
        )
        store.save(domain: "api.example.com", jws: injected)

        XCTAssertNil(
            lifecycle.verifiedPinset(forDomain: "api.example.com"),
            "Only the configured signing key is trusted"
        )
    }

    func testStoredJWSIsReverifiedWithRotatedKeyInList() throws {
        // The Keychain entry was written after the server rotated its signing key. Both the old
        // and the new key are trusted, and the JWS kid selects the new one.
        let rotatedKeys = JWSTestHelper.generateKeyPair()
        let rotatedKid = CryptoService.keyIdentifier(forPublicKey: rotatedKeys.publicKeyBase64)
        let lifecycle = makeLifecycle(
            publicKeys: [keys.publicKeyBase64, rotatedKeys.publicKeyBase64]
        )
        let jws = try makeJWS(
            pins: ["rotated-pin"],
            iat: nowEpoch - 30,
            exp: nowEpoch + 3_600,
            key: rotatedKeys.privateKey,
            kid: rotatedKid
        )
        store.save(domain: "api.example.com", jws: jws)

        XCTAssertEqual(
            lifecycle.verifiedPinset(forDomain: "api.example.com")?.pins,
            ["rotated-pin"],
            "A stored JWS is re-verified with the whole trust-anchor list"
        )
    }

    func testMalformedStoredJWSIsRejected() {
        let lifecycle = makeLifecycle()
        store.save(domain: "api.example.com", jws: "not-a-jws")

        XCTAssertNil(lifecycle.verifiedPinset(forDomain: "api.example.com"))
        XCTAssertNil(lifecycle.lastVerifiedIat(forDomain: "api.example.com"))
    }

    func testGenuineJWSForAnotherDomainIsRejected() throws {
        let lifecycle = makeLifecycle()
        let jws = try makeJWS(
            domain: "cdn.example.com",
            pins: ["cdn-pin"],
            iat: nowEpoch - 30,
            exp: nowEpoch + 3_600
        )
        store.save(domain: "api.example.com", jws: jws)

        XCTAssertNil(
            lifecycle.verifiedPinset(forDomain: "api.example.com"),
            "A valid signature for another domain must not authorize this key"
        )
    }

    func testVerifiedPinsetReturnsUnexpiredEntry() throws {
        let lifecycle = makeLifecycle()
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch - 30, exp: nowEpoch + 60)
        store.save(domain: "api.example.com", jws: jws)

        let pinset = lifecycle.verifiedPinset(forDomain: "api.example.com")

        XCTAssertEqual(pinset?.pins, ["pin"])
        XCTAssertEqual(pinset?.iat, nowEpoch - 30)
    }

    // MARK: - Anti-rollback

    func testLowerIatIsRejected() throws {
        let lifecycle = makeLifecycle()
        let trusted = try makeJWS(pins: ["pin-1"], iat: 100, exp: nowEpoch + 3_600)
        let stale = try makeJWS(pins: ["pin-2"], iat: 99, exp: nowEpoch + 3_600)

        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", jws: trusted, receivedIat: 100),
            .accepted
        )
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", jws: stale, receivedIat: 99),
            .rejectedStaleIat(stored: 100, received: 99)
        )

        XCTAssertEqual(
            store.load(domain: "api.example.com")?.jws,
            trusted,
            "A stale set must not replace the trusted JWS"
        )
        XCTAssertEqual(lifecycle.lastVerifiedIat(forDomain: "api.example.com"), 100)
    }

    func testEqualIatIsAccepted() throws {
        let lifecycle = makeLifecycle()
        let first = try makeJWS(pins: ["pin-1"], iat: 100, exp: nowEpoch + 3_600)
        let second = try makeJWS(pins: ["pin-2"], iat: 100, exp: nowEpoch + 7_200)

        lifecycle.accept(domain: "api.example.com", jws: first, receivedIat: 100)
        let result = lifecycle.accept(domain: "api.example.com", jws: second, receivedIat: 100)

        XCTAssertEqual(result, .accepted)
        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, second)
    }

    func testHigherIatIsAccepted() throws {
        let lifecycle = makeLifecycle()
        let first = try makeJWS(pins: ["pin-1"], iat: 100, exp: nowEpoch + 3_600)
        let second = try makeJWS(pins: ["pin-2"], iat: 101, exp: nowEpoch + 3_600)

        lifecycle.accept(domain: "api.example.com", jws: first, receivedIat: 100)
        let result = lifecycle.accept(domain: "api.example.com", jws: second, receivedIat: 101)

        XCTAssertEqual(result, .accepted)
        XCTAssertEqual(lifecycle.lastVerifiedIat(forDomain: "api.example.com"), 101)
    }

    func testAntiRollbackIsIndependentPerDomain() throws {
        let lifecycle = makeLifecycle()
        let api200 = try makeJWS(domain: "api.example.com", pins: ["a"], iat: 200, exp: nowEpoch + 3_600)
        let cdn100 = try makeJWS(domain: "cdn.example.com", pins: ["b"], iat: 100, exp: nowEpoch + 3_600)
        let cdn150 = try makeJWS(domain: "cdn.example.com", pins: ["b2"], iat: 150, exp: nowEpoch + 3_600)
        let api150 = try makeJWS(domain: "api.example.com", pins: ["a2"], iat: 150, exp: nowEpoch + 3_600)

        lifecycle.accept(domain: "api.example.com", jws: api200, receivedIat: 200)
        lifecycle.accept(domain: "cdn.example.com", jws: cdn100, receivedIat: 100)

        XCTAssertEqual(
            lifecycle.accept(domain: "cdn.example.com", jws: cdn150, receivedIat: 150),
            .accepted,
            "A domain with a lower marker must still accept a newer set"
        )
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", jws: api150, receivedIat: 150),
            .rejectedStaleIat(stored: 200, received: 150),
            "Markers must not leak between domains"
        )
    }

    func testMarkerSurvivesExpiry() throws {
        let lifecycle = makeLifecycle()
        let expired = try makeJWS(pins: ["old"], iat: 100, exp: nowEpoch - 60)
        store.save(domain: "api.example.com", jws: expired)

        XCTAssertNotNil(store.load(domain: "api.example.com"), "Expiry must not delete the stored entry")
        XCTAssertNil(lifecycle.verifiedPinset(forDomain: "api.example.com"), "Expired pins must not be used")
        XCTAssertEqual(lifecycle.lastVerifiedIat(forDomain: "api.example.com"), 100, "The marker survives expiry")

        let replay = try makeJWS(pins: ["replay"], iat: 99, exp: nowEpoch + 3_600)
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", jws: replay, receivedIat: 99),
            .rejectedStaleIat(stored: 100, received: 99),
            "A replayed older set must be rejected even after expiry"
        )
        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, expired)
    }

    func testInjectedEntryCannotForgeHighIat() throws {
        let lifecycle = makeLifecycle()
        let attacker = JWSTestHelper.generateKeyPair()

        // An attacker with Keychain-write access swaps in their own JWS claiming a far-future iat.
        let forged = try makeJWS(
            pins: ["attacker-pin"],
            iat: nowEpoch + 5_000,
            exp: nowEpoch + 9_000,
            key: attacker.privateKey
        )
        store.save(domain: "api.example.com", jws: forged)

        XCTAssertNil(
            lifecycle.lastVerifiedIat(forDomain: "api.example.com"),
            "An unverifiable entry must not supply an anti-rollback marker"
        )

        // The forged marker must not block a genuine set from being accepted.
        let genuine = try makeJWS(pins: ["leaf-pin"], iat: nowEpoch - 10, exp: nowEpoch + 3_600)
        XCTAssertEqual(
            lifecycle.accept(domain: "api.example.com", jws: genuine, receivedIat: nowEpoch - 10),
            .accepted
        )
        XCTAssertEqual(lifecycle.lastVerifiedIat(forDomain: "api.example.com"), nowEpoch - 10)
    }

    // MARK: - Refresh gating

    func testMaybeRefreshRunsWithoutAnyRecordedRefresh() throws {
        let lifecycle = makeLifecycle()
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 90 * 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertTrue(triggered)
        XCTAssertEqual(refreshCount, 1)
    }

    func testNoRefreshWhenFreshAndFarFromExpiry() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 30 * 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertFalse(triggered)
        XCTAssertEqual(refreshCount, 0)
    }

    func testRefreshWhenLastRefreshIsOlderThanOneDay() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now.addingTimeInterval(-25 * 60 * 60))
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 30 * 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testNoRefreshJustUnderOneDay() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now.addingTimeInterval(-23 * 60 * 60))
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 30 * 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        XCTAssertFalse(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testRefreshWhenPinsetIsInsideItsScaledWindow() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        // 10-day lifetime, issued 9 days ago: 1 day left, inside the lifetime/3 window.
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch - 9 * 24 * 60 * 60, exp: nowEpoch + 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        var refreshCount = 0
        let triggered = lifecycle.maybeRefresh(configuredDomains: ["api.example.com"], now: now) {
            refreshCount += 1
        }

        XCTAssertTrue(triggered, "A pinset inside its scaled refresh window must trigger a refresh")
        XCTAssertEqual(refreshCount, 1)
    }

    func testRefreshWindowScalesWithShortLivedTokens() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        // 1-hour token: the window is a third of its lifetime (20 minutes).
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 3_600)
        store.save(domain: "api.example.com", jws: jws)

        XCTAssertFalse(
            lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now.addingTimeInterval(10 * 60)),
            "A fresh 1h token must not schedule a refresh 10 minutes in"
        )
        XCTAssertTrue(
            lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now.addingTimeInterval(45 * 60)),
            "A 1h token with 15 minutes left is inside its 20-minute window"
        )
    }

    func testRefreshWhenAnyConfiguredPinsetIsExpiredOrMissing() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)
        let valid = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 30 * 24 * 60 * 60)
        let expired = try makeJWS(domain: "cdn.example.com", pins: ["pin"], iat: nowEpoch - 7_200, exp: nowEpoch - 1)
        store.save(domain: "api.example.com", jws: valid)
        store.save(domain: "cdn.example.com", jws: expired)

        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com", "cdn.example.com"], now: now))
        XCTAssertTrue(lifecycle.shouldRefresh(configuredDomains: ["api.example.com", "missing.example.com"], now: now))
        XCTAssertFalse(lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }

    func testRefreshWhenStoredPinsetFailsVerification() throws {
        let lifecycle = makeLifecycle()
        lifecycle.recordRefresh(at: now)

        let attacker = JWSTestHelper.generateKeyPair()
        let injected = try makeJWS(
            pins: ["injected-pin"],
            iat: nowEpoch,
            exp: nowEpoch + 30 * 24 * 60 * 60,
            key: attacker.privateKey
        )
        store.save(domain: "api.example.com", jws: injected)

        XCTAssertTrue(
            lifecycle.shouldRefresh(configuredDomains: ["api.example.com"], now: now),
            "An unverifiable pinset must not suppress a refresh"
        )
    }

    func testRefreshTimestampPersistsAcrossLifecycleInstances() throws {
        let first = makeLifecycle()
        first.recordRefresh(at: now)
        let jws = try makeJWS(pins: ["pin"], iat: nowEpoch, exp: nowEpoch + 30 * 24 * 60 * 60)
        store.save(domain: "api.example.com", jws: jws)

        let second = makeLifecycle()
        XCTAssertEqual(second.lastRefresh, now)
        XCTAssertFalse(second.shouldRefresh(configuredDomains: ["api.example.com"], now: now))
    }
}
