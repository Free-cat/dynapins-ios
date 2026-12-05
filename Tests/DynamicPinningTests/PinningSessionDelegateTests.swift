@testable import DynamicPinning
import Security
import XCTest

/// Tests for leaf-strict authorization and domain/wildcard matching.
final class PinningSessionDelegateTests: XCTestCase {

    // MARK: - Leaf-strict pinning

    func testNonConfiguredHostUsesDefaultHandling() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])

        let decision = delegate.decision(
            forHost: "other.example.org",
            chain: [SPKIFixtures.leaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .performDefaultHandling)
    }

    func testConfiguredHostWithoutPinsFailsClosed() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])

        let decision = delegate.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .deny)
    }

    func testMatchingLeafPinIsAuthorized() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])

        let decision = delegate.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .allow)
    }

    func testLeafPinIsMatchedCaseSensitively() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin.lowercased()])

        let decision = delegate.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .deny, "A mangled pin must not authorize")
    }

    func testIntermediatePinAloneDoesNotAuthorize() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.intermediatePin])

        let decision = delegate.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.leaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .deny, "An intermediate pin must never stand in for the leaf pin")
    }

    func testRogueLeafIsRejectedEvenWithMatchingIntermediatePin() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(
            forDomain: "api.example.com",
            pins: [SPKIFixtures.leafPin, SPKIFixtures.intermediatePin]
        )

        let decision = delegate.decision(
            forHost: "api.example.com",
            chain: [SPKIFixtures.rogueLeaf, SPKIFixtures.intermediate]
        )

        XCTAssertEqual(decision, .deny, "A rogue leaf from the same intermediate must be rejected")
    }

    func testMissingLeafFailsClosed() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])

        XCTAssertEqual(delegate.decision(forHost: "api.example.com", chain: []), .deny)
        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.intermediate]),
            .deny,
            "The first chain entry is the leaf; an intermediate in that position must not pass"
        )
    }

    func testPinsetReplacementSupportsRotation() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])

        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])
        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )

        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.rogueLeafPin])
        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .deny,
            "The new pinset must replace, not extend, the old one"
        )
        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.rogueLeaf]),
            .allow
        )
    }

    func testDelegateLoadsUnexpiredPinsetFromStore() {
        let store = InMemoryPinsetStore()
        store.save(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            expiresAt: Date().addingTimeInterval(3_600),
            iat: 1
        )
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], store: store)

        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .allow,
            "The delegate must read a stored pinset when it has none in memory"
        )
    }

    func testDelegateIgnoresExpiredPinsetFromStore() {
        let store = InMemoryPinsetStore()
        store.save(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            expiresAt: Date().addingTimeInterval(-60),
            iat: 1
        )
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], store: store)

        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .deny,
            "Expired pins must not authorize even when read from the store"
        )
    }

    // MARK: - Wildcard matching

    func testWildcardMatchesExactlyOneExtraLabel() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])

        XCTAssertEqual(delegate.matchedPattern(forHost: "api.example.com"), "*.example.com")
        XCTAssertEqual(delegate.matchedPattern(forHost: "API.EXAMPLE.COM"), "*.example.com")
        XCTAssertEqual(delegate.matchedPattern(forHost: "api.example.com."), "*.example.com")
    }

    func testWildcardDoesNotMatchBaseDomain() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])

        XCTAssertNil(delegate.matchedPattern(forHost: "example.com"))
    }

    func testWildcardDoesNotMatchTwoExtraLabels() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])

        XCTAssertNil(delegate.matchedPattern(forHost: "a.b.example.com"))
    }

    func testWildcardRequiresDotBoundary() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])

        XCTAssertNil(delegate.matchedPattern(forHost: "notexample.com"))
        XCTAssertNil(delegate.matchedPattern(forHost: "badexample.com"))
    }

    func testWildcardAuthorizesMatchingHostWithLeafPin() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])
        delegate.updatePins(forDomain: "*.example.com", pins: [SPKIFixtures.leafPin])

        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )
        XCTAssertEqual(
            delegate.decision(forHost: "a.b.example.com", chain: [SPKIFixtures.leaf]),
            .performDefaultHandling,
            "A two-label subdomain is not covered by the wildcard pattern"
        )
    }

    // MARK: - Exact matching

    func testExactDomainIsCaseInsensitive() {
        let delegate = PinningSessionDelegate(configuredDomains: ["API.Example.COM"])

        XCTAssertEqual(delegate.matchedPattern(forHost: "api.example.com"), "api.example.com")
        XCTAssertEqual(delegate.matchedPattern(forHost: "API.EXAMPLE.COM"), "api.example.com")
    }

    func testExactDomainDoesNotMatchSubdomain() {
        let delegate = PinningSessionDelegate(configuredDomains: ["example.com"])

        XCTAssertEqual(delegate.matchedPattern(forHost: "example.com"), "example.com")
        XCTAssertNil(delegate.matchedPattern(forHost: "api.example.com"))
    }

    // MARK: - Multi-domain isolation

    func testEachConfiguredDomainAuthorizesOnlyAgainstItsOwnPinset() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com", "cdn.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])
        delegate.updatePins(forDomain: "cdn.example.com", pins: [SPKIFixtures.rogueLeafPin])

        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )
        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.rogueLeaf]),
            .deny,
            "Domain A must not accept the pin configured for domain B"
        )
        XCTAssertEqual(
            delegate.decision(forHost: "cdn.example.com", chain: [SPKIFixtures.rogueLeaf]),
            .allow
        )
        XCTAssertEqual(
            delegate.decision(forHost: "cdn.example.com", chain: [SPKIFixtures.leaf]),
            .deny,
            "Domain B must not accept the pin configured for domain A"
        )
    }

    func testRequestToDomainAWithDomainBPinIsDenied() {
        let delegate = PinningSessionDelegate(configuredDomains: ["a.example.com", "b.example.com"])
        delegate.updatePins(forDomain: "a.example.com", pins: [SPKIFixtures.leafPin])
        delegate.updatePins(forDomain: "b.example.com", pins: [SPKIFixtures.rogueLeafPin])

        XCTAssertEqual(
            delegate.decision(forHost: "a.example.com", chain: [SPKIFixtures.rogueLeaf]),
            .deny
        )
        XCTAssertEqual(
            delegate.decision(forHost: "a.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )
    }

    func testStoredPinsetForOneDomainDoesNotAuthorizeAnother() {
        let store = InMemoryPinsetStore()
        store.save(
            domain: "a.example.com",
            pins: [SPKIFixtures.leafPin],
            expiresAt: Date().addingTimeInterval(3_600),
            iat: 1
        )
        let delegate = PinningSessionDelegate(
            configuredDomains: ["a.example.com", "b.example.com"],
            store: store
        )

        XCTAssertEqual(
            delegate.decision(forHost: "a.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )
        XCTAssertEqual(
            delegate.decision(forHost: "b.example.com", chain: [SPKIFixtures.leaf]),
            .deny,
            "A pinset stored for A must never authorize configured domain B"
        )
    }

    func testConfiguredDomainsAreNotInterchangeable() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com", "cdn.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])

        XCTAssertEqual(
            delegate.decision(forHost: "cdn.example.com", chain: [SPKIFixtures.leaf]),
            .deny,
            "A configured domain without its own pinset fails closed"
        )
        XCTAssertEqual(
            delegate.decision(forHost: "cdn.example.com", chain: [SPKIFixtures.leaf]),
            .deny
        )
    }

    // MARK: - Wildcard matching matrix

    func testWildcardMatchingMatrix() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])

        XCTAssertEqual(delegate.matchedPattern(forHost: "api.example.com"), "*.example.com")
        XCTAssertEqual(delegate.matchedPattern(forHost: "API.EXAMPLE.COM"), "*.example.com")
        XCTAssertEqual(delegate.matchedPattern(forHost: "Api.Example.Com."), "*.example.com")
        XCTAssertNil(delegate.matchedPattern(forHost: "example.com"))
        XCTAssertNil(delegate.matchedPattern(forHost: "a.b.example.com"))
        XCTAssertNil(delegate.matchedPattern(forHost: "notexample.com"))
    }

    func testWildcardPinsetDoesNotAuthorizeUnrelatedHost() {
        let delegate = PinningSessionDelegate(configuredDomains: ["*.example.com"])
        delegate.updatePins(forDomain: "*.example.com", pins: [SPKIFixtures.leafPin])

        XCTAssertEqual(
            delegate.decision(forHost: "api.example.com", chain: [SPKIFixtures.leaf]),
            .allow
        )
        XCTAssertEqual(
            delegate.decision(forHost: "notexample.com", chain: [SPKIFixtures.leaf]),
            .performDefaultHandling,
            "A wildcard pinset must not extend to an unrelated host"
        )
    }

    // MARK: - Pin-failure signal

    func testPinFailureSignalIsConsumedOnce() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])

        XCTAssertFalse(delegate.consumePinFailure(forHost: "api.example.com"))

        delegate.recordPinFailure(forHost: "api.example.com")

        XCTAssertTrue(delegate.consumePinFailure(forHost: "api.example.com"))
        XCTAssertFalse(
            delegate.consumePinFailure(forHost: "api.example.com"),
            "A pinned failure must only trigger one refresh"
        )
    }

    func testPinFailureSignalIsPerHost() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com", "cdn.example.com"])

        delegate.recordPinFailure(forHost: "api.example.com")

        XCTAssertTrue(delegate.consumePinFailure(forHost: "API.EXAMPLE.COM."))
        XCTAssertFalse(delegate.consumePinFailure(forHost: "cdn.example.com"))
    }
}
