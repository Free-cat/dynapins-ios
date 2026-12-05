@testable import DynamicPinning
import XCTest

/// Tests for JWS persistence semantics, including that expiry does not delete the marker.
final class PinsetStoreTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testSaveAndLoadRoundTrip() {
        let store = InMemoryPinsetStore()

        store.save(domain: "api.example.com", jws: "header.payload.signature")

        let pinset = store.load(domain: "api.example.com")

        XCTAssertEqual(pinset?.domain, "api.example.com")
        XCTAssertEqual(pinset?.jws, "header.payload.signature")
    }

    func testSaveReplacesExistingPinset() {
        let store = InMemoryPinsetStore()

        store.save(domain: "api.example.com", jws: "old.jws.token")
        store.save(domain: "api.example.com", jws: "new.jws.token")

        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, "new.jws.token")
    }

    func testLoadReturnsStoredEntryWithoutDeletingIt() {
        let store = InMemoryPinsetStore()

        store.save(domain: "api.example.com", jws: "signed.jws.token")

        let pinset = store.load(domain: "api.example.com")

        XCTAssertNotNil(pinset, "The signed JWS must stay until explicitly deleted so its iat survives")
        XCTAssertEqual(pinset?.jws, "signed.jws.token")
        XCTAssertEqual(store.allDomains(), ["api.example.com"])
    }

    func testDeleteRemovesPinsetAndMarker() {
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", jws: "signed.jws.token")

        store.delete(domain: "api.example.com")

        XCTAssertNil(store.load(domain: "api.example.com"))
        XCTAssertTrue(store.allDomains().isEmpty)
    }

    func testAllDomainsReturnsEveryStoredDomain() {
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", jws: "token-a")
        store.save(domain: "cdn.example.com", jws: "token-b")

        XCTAssertEqual(Set(store.allDomains()), Set(["api.example.com", "cdn.example.com"]))
    }

    func testDomainKeysAreNormalized() {
        let store = InMemoryPinsetStore()
        store.save(domain: "API.Example.COM.", jws: "signed.jws.token")

        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, "signed.jws.token")
        XCTAssertEqual(store.allDomains(), ["api.example.com"])
    }

    func testStoredPinsetRoundTripsThroughJSON() throws {
        let pinset = StoredPinset(domain: "api.example.com", jws: "header.payload.signature")

        let data = try JSONEncoder().encode(pinset)
        let decoded = try JSONDecoder().decode(StoredPinset.self, from: data)

        XCTAssertEqual(decoded, pinset)
    }

    func testStoredPinsetDoesNotCarryDecodedPins() throws {
        let pinset = StoredPinset(domain: "api.example.com", jws: "header.payload.signature")

        let json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(pinset)) as? [String: Any]
        )

        XCTAssertEqual(Set(json.keys), Set(["domain", "jws"]), "Only the signed envelope is persisted")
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
