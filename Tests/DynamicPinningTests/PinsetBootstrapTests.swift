@testable import DynamicPinning
import XCTest

/// Tests that initialization primes the delegate from the persistent store before network fetch.
final class PinsetBootstrapTests: XCTestCase {

    override func setUp() {
        super.setUp()
        #if DEBUG
        DynamicPinning.resetForTesting()
        #endif
    }

    override func tearDown() {
        #if DEBUG
        DynamicPinning.resetForTesting()
        #endif
        super.tearDown()
    }

    func testInitializeLoadsUnexpiredPinsetBeforeNetworkFetch() {
        let store = InMemoryPinsetStore()
        store.save(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            expiresAt: Date().addingTimeInterval(3_600),
            iat: Int(Date().timeIntervalSince1970)
        )
        DynamicPinning.installStoreForTesting(store)

        DynamicPinning.initialize(
            signingPublicKey: "dGVzdF9wdWJsaWNfa2V5",
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let decision = DynamicPinning.delegateForTesting?.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf]
        )

        XCTAssertEqual(decision, .allow, "A cached unexpired pinset must work before the fetch completes")
    }

    func testInitializeDoesNotLoadExpiredPinset() {
        let store = InMemoryPinsetStore()
        let iat = Int(Date().timeIntervalSince1970)
        store.save(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            expiresAt: Date().addingTimeInterval(-60),
            iat: iat
        )
        DynamicPinning.installStoreForTesting(store)

        DynamicPinning.initialize(
            signingPublicKey: "dGVzdF9wdWJsaWNfa2V5",
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let decision = DynamicPinning.delegateForTesting?.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf]
        )

        XCTAssertEqual(decision, .deny, "Expired cached pins must not authorize")
        XCTAssertEqual(store.lastIat(domain: "api.example.com"), iat, "The anti-rollback marker must remain")
    }
}
