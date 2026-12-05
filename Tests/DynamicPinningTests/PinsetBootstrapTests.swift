@testable import DynamicPinning
import XCTest

/// Tests that initialization primes the delegate from the persistent store before network fetch,
/// re-verifying the stored JWS first.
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

    func testInitializeLoadsVerifiedUnexpiredPinsetBeforeNetworkFetch() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", jws: jws)
        DynamicPinning.installStoreForTesting(store)

        DynamicPinning.initialize(
            signingPublicKey: keys.publicKeyBase64,
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let decision = DynamicPinning.delegateForTesting?.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf]
        )

        XCTAssertEqual(decision, .allow, "A cached JWS that re-verifies must work before the fetch completes")
    }

    func testInitializeDoesNotLoadTamperedStoredPinset() throws {
        let appKeys = JWSTestHelper.generateKeyPair()
        let attackerKeys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let injected = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.rogueLeafPin],
            privateKey: attackerKeys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", jws: injected)
        DynamicPinning.installStoreForTesting(store)

        DynamicPinning.initialize(
            signingPublicKey: appKeys.publicKeyBase64,
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let decision = DynamicPinning.delegateForTesting?.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf]
        )

        XCTAssertEqual(decision, .deny, "An injected JWS without a valid signature must not authorize")
        XCTAssertNil(store.load(domain: "api.example.com"), "The unverifiable entry is discarded")
    }

    func testInitializeDoesNotLoadExpiredPinset() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now - 7_200,
            exp: now - 60
        )
        let store = InMemoryPinsetStore()
        store.save(domain: "api.example.com", jws: jws)
        DynamicPinning.installStoreForTesting(store)

        DynamicPinning.initialize(
            signingPublicKey: keys.publicKeyBase64,
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let decision = DynamicPinning.delegateForTesting?.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf]
        )

        XCTAssertEqual(decision, .deny, "Expired cached pins must not authorize")
        XCTAssertNotNil(store.load(domain: "api.example.com"), "The signed entry must remain so its iat survives")
    }
}
