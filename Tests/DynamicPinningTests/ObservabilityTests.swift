@testable import DynamicPinning
import Security
import XCTest

/// Tests for observe-only mode and the observability hook.
final class ObservabilityTests: XCTestCase {

    // MARK: - Strict mode (default)

    func testStrictModeCancelsPinMismatchAndEmitsFailure() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.rogueLeafPin])
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .cancelAuthenticationChallenge)
        XCTAssertTrue(
            delegate.consumePinFailure(forHost: "api.example.com"),
            "Strict mode must record the denial so a refresh can be triggered"
        )
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .pinMismatch)])
    }

    func testStrictModeCancelsWhenNoPinsetIsAvailable() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .cancelAuthenticationChallenge)
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .noPinset)])
    }

    // MARK: - Observe-only mode

    func testObserveOnlyAllowsPinMismatchAndEmitsFailure() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], observeOnly: true)
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.rogueLeafPin])
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        var credential: URLCredential?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, offered in
            disposition = result
            credential = offered
        }

        XCTAssertTrue(disposition == .useCredential)
        XCTAssertNotNil(credential)
        XCTAssertFalse(
            delegate.consumePinFailure(forHost: "api.example.com"),
            "An allowed connection must not signal a pin failure"
        )
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .pinMismatch)])
    }

    func testObserveOnlyUsesDefaultHandlingWhenNoPinsetExists() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], observeOnly: true)
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .performDefaultHandling)
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .noPinset)])
    }

    func testObserveOnlyStillCancelsTLSFailure() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], observeOnly: true)
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])
        delegate.trustEvaluator = { _ in false }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(
            disposition == .cancelAuthenticationChallenge,
            "Observe-only must never bypass chain, hostname or expiry validation"
        )
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .tlsFailure)])
    }

    func testObserveOnlyEmitsNothingForNonConfiguredHost() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"], observeOnly: true)
        delegate.trustEvaluator = { _ in true }

        let noEvent = expectation(description: "no event")
        noEvent.isInverted = true
        delegate.setObservabilityHandler { _ in noEvent.fulfill() }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "other.example.org", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .performDefaultHandling)
        wait(for: [noEvent], timeout: 0.2)
    }

    func testObserveOnlyCanBeToggledBackToStrict() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.rogueLeafPin])
        delegate.trustEvaluator = { _ in true }

        delegate.setObserveOnly(true)
        var allowed: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            allowed = result
        }
        XCTAssertTrue(allowed == .useCredential)

        delegate.setObserveOnly(false)
        var blocked: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            blocked = result
        }
        XCTAssertTrue(blocked == .cancelAuthenticationChallenge)
    }

    // MARK: - Success and empty hook

    func testMatchingPinEmitsSuccess() {
        let delegate = PinningSessionDelegate(configuredDomains: ["API.Example.COM."])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "success event")
        var events: [PinningEvent] = []
        delegate.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .useCredential)
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.success(host: "api.example.com")])
    }

    func testNilHandlerIsANoOp() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.rogueLeafPin])
        delegate.trustEvaluator = { _ in true }
        delegate.setObservabilityHandler(nil)

        var disposition: URLSession.AuthChallengeDisposition?
        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(disposition == .cancelAuthenticationChallenge)
    }

    func testHandlerCanBeReplaced() {
        let delegate = PinningSessionDelegate(configuredDomains: ["api.example.com"])
        delegate.updatePins(forDomain: "api.example.com", pins: [SPKIFixtures.leafPin])
        delegate.trustEvaluator = { _ in true }

        let eventExpectation = expectation(description: "success event")
        var firstEvents: [PinningEvent] = []
        var secondEvents: [PinningEvent] = []
        delegate.setObservabilityHandler { firstEvents.append($0) }
        delegate.setObservabilityHandler {
            secondEvents.append($0)
            eventExpectation.fulfill()
        }

        delegate.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { _, _ in }

        wait(for: [eventExpectation], timeout: 1)
        XCTAssertTrue(firstEvents.isEmpty)
        XCTAssertEqual(secondEvents, [.success(host: "api.example.com")])
    }

    // MARK: - Public API wiring

    func testPublicSettersConfigureTheLiveDelegate() {
        #if DEBUG
        DynamicPinning.resetForTesting()
        #endif
        defer {
            #if DEBUG
            DynamicPinning.resetForTesting()
            #endif
        }

        let eventExpectation = expectation(description: "failure event")
        var events: [PinningEvent] = []
        DynamicPinning.setObservabilityHandler {
            events.append($0)
            eventExpectation.fulfill()
        }
        DynamicPinning.setObserveOnly(true)
        DynamicPinning.initialize(
            signingPublicKey: "dGVzdF9wdWJsaWNfa2V5",
            pinningServiceURL: URL(string: "https://example.com/cert-fingerprint")!,
            domains: ["api.example.com"]
        )

        let delegate = DynamicPinning.delegateForTesting
        delegate?.trustEvaluator = { _ in true }

        var disposition: URLSession.AuthChallengeDisposition?
        delegate?.handleServerTrust(forHost: "api.example.com", serverTrust: makeTrust()) { result, _ in
            disposition = result
        }

        XCTAssertTrue(
            disposition == .performDefaultHandling,
            "Observe-only with no pinset must defer to default handling"
        )
        wait(for: [eventExpectation], timeout: 1)
        XCTAssertEqual(events, [.failure(host: "api.example.com", reason: .noPinset)])
    }

    // MARK: - Helpers

    /// Builds a trust object from the fixture chain without evaluating it.
    private func makeTrust() -> SecTrust {
        let certificates = [SPKIFixtures.leaf, SPKIFixtures.intermediate] as CFArray
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(certificates, SecPolicyCreateBasicX509(), &trust)
        precondition(status == errSecSuccess, "Failed to create test trust: \(status)")
        return trust!
    }
}
