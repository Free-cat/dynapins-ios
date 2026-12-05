@testable import DynamicPinning
import XCTest

/// Tests for pinset persistence semantics, including that expiry does not delete the marker.
final class PinsetStoreTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testSaveAndLoadRoundTrip() {
        let store = InMemoryPinsetStore()
        let expiresAt = now.addingTimeInterval(3_600)

        store.save(
            domain: "api.example.com",
            pins: ["leaf-pin", "intermediate-pin"],
            expiresAt: expiresAt,
            iat: 1_700_000_000
        )

        let pinset = store.load(domain: "api.example.com")

        XCTAssertEqual(pinset?.domain, "api.example.com")
        XCTAssertEqual(pinset?.pins, ["leaf-pin", "intermediate-pin"])
        XCTAssertEqual(pinset?.expiresAt, expiresAt)
        XCTAssertEqual(pinset?.iat, 1_700_000_000)
    }

    func testSaveReplacesExistingPinset() {
        let store = InMemoryPinsetStore()

        store.save(domain: "api.example.com", pins: ["old"], expiresAt: now, iat: 10)
        store.save(domain: "api.example.com", pins: ["new"], expiresAt: now.addingTimeInterval(60), iat: 20)

        XCTAssertEqual(store.load(domain: "api.example.com")?.pins, ["new"])
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), 20)
    }

    func testLoadReturnsExpiredPinsetWithoutDeletingIt() {
        let store = InMemoryPinsetStore()
        let expiredAt = now.addingTimeInterval(-60)

        store.save(domain: "api.example.com", pins: ["old"], expiresAt: expiredAt, iat: 100)

        let pinset = store.load(domain: "api.example.com")

        XCTAssertNotNil(pinset, "An expired pinset must still be returned so its iat survives")
        XCTAssertTrue(pinset?.isExpired(at: now) ?? false)
        XCTAssertEqual(pinset?.iat, 100)
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), 100)
        XCTAssertEqual(store.allDomains(), ["api.example.com"])
    }

    func testDeleteRemovesPinsetAndMarker() {
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", pins: ["pin"], expiresAt: now, iat: 5)

        store.delete(domain: "api.example.com")

        XCTAssertNil(store.load(domain: "api.example.com"))
        XCTAssertNil(store.lastIat(domain: "api.example.com"))
        XCTAssertTrue(store.allDomains().isEmpty)
    }

    func testAllDomainsReturnsEveryStoredDomain() {
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", pins: ["a"], expiresAt: now, iat: 1)
        store.save(domain: "cdn.example.com", pins: ["b"], expiresAt: now, iat: 1)

        XCTAssertEqual(Set(store.allDomains()), Set(["api.example.com", "cdn.example.com"]))
    }

    func testDomainKeysAreNormalized() {
        let store = InMemoryPinsetStore()
        store.save(domain: "API.Example.COM.", pins: ["pin"], expiresAt: now, iat: 1)

        XCTAssertNotNil(store.load(domain: "api.example.com"))
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), 1)
        XCTAssertEqual(store.allDomains(), ["api.example.com"])
    }

    func testPinsetIsNotExpiredBeforeItsExpiry() {
        let pinset = Pinset(
            domain: "api.example.com",
            pins: ["pin"],
            expiresAt: now,
            iat: 1
        )

        XCTAssertFalse(pinset.isExpired(at: now.addingTimeInterval(-1)))
        XCTAssertTrue(pinset.isExpired(at: now))
    }
}
