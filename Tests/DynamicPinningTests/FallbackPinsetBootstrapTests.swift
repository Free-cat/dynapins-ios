@testable import DynamicPinning
import XCTest

/// Tests for the bundled **Fallback pinset** cold-start ladder:
/// Keychain → verified fallback → fail-closed.
final class FallbackPinsetBootstrapTests: XCTestCase {

    private let serviceURL = URL(string: "https://127.0.0.1:1/v1/pins")!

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

    // MARK: - Cold start

    func testColdStartUsesVerifiedFallbackWhenKeychainIsEmpty() throws {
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
        DynamicPinning.installStoreForTesting(store)
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": jws])
        )

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .allow)
        XCTAssertNil(store.load(domain: "api.example.com"),
                     "The bundled fallback is applied in memory, not persisted")
    }

    func testFallbackWildcardIsUsedForMatchingConfiguredHost() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "*.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)
        let source = StubFallbackPinsetSource(["*.example.com": jws])
        XCTAssertNotNil(source.jws(forDomain: "api.example.com"), "The wildcard fallback must be found")
        DynamicPinning.installFallbackSourceForTesting(source)

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .allow)
        XCTAssertNil(store.load(domain: "api.example.com"),
                     "The wildcard fallback is applied in memory, not persisted")
    }

    // MARK: - Rejection

    func testExpiredFallbackIsRejected() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now - 7_200,
            exp: now - 3_600
        )
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": jws])
        )

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .deny)
        XCTAssertNil(store.load(domain: "api.example.com"), "An expired fallback must not be persisted")
    }

    func testTamperedFallbackIsRejected() throws {
        // The fallback is signed by a different key than the one configured in the app.
        let signingKeys = JWSTestHelper.generateKeyPair()
        let appKeys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: signingKeys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": jws])
        )

        initialize(publicKey: appKeys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .deny)
        XCTAssertNil(store.load(domain: "api.example.com"), "An invalid signature must not be persisted")
    }

    func testWrongDomainFallbackIsRejected() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "cdn.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": jws])
        )

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .deny)
        XCTAssertNil(store.load(domain: "api.example.com"))
    }

    func testMissingFallbackFileLeavesDomainFailClosed() {
        let keys = JWSTestHelper.generateKeyPair()
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)

        // The test bundle has no PinsFallback.json, which is the missing-file case.
        let source = BundledFallbackPinsetSource(bundle: Bundle(for: type(of: self)))
        XCTAssertNil(source.jws(forDomain: "api.example.com"))
        DynamicPinning.installFallbackSourceForTesting(source)

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .deny)
        XCTAssertNil(store.load(domain: "api.example.com"))
    }

    // MARK: - Precedence and anti-rollback

    func testValidKeychainPinsetIsNotOverriddenByFallback() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let store = InMemoryPinsetStore()
        let cachedJWS = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now,
            exp: now + 3_600
        )
        store.save(domain: "api.example.com", jws: cachedJWS)
        DynamicPinning.installStoreForTesting(store)

        let fallbackJWS = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.rogueLeafPin],
            privateKey: keys.privateKey,
            iat: now + 10,
            exp: now + 7_200
        )
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": fallbackJWS])
        )

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .allow, "The cached pinset must authorize")
        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, cachedJWS, "The fallback must not replace the cache")
    }

    func testOlderFallbackIsAppliedWhenStoredTokenExpired() throws {
        let keys = JWSTestHelper.generateKeyPair()
        let now = Int(Date().timeIntervalSince1970)
        let store = InMemoryPinsetStore()

        // An expired Keychain set still carries the trusted anti-rollback marker.
        let cachedJWS = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: ["cached-pin"],
            privateKey: keys.privateKey,
            iat: now,
            exp: now - 60
        )
        store.save(domain: "api.example.com", jws: cachedJWS)
        DynamicPinning.installStoreForTesting(store)

        let fallbackJWS = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: keys.privateKey,
            iat: now - 3_600,
            exp: now + 3_600
        )
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": fallbackJWS])
        )

        initialize(publicKey: keys.publicKeyBase64, domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .allow,
                       "The bundled fallback must bridge an expired stored token offline")
        XCTAssertEqual(store.load(domain: "api.example.com")?.jws, cachedJWS,
                       "The fallback must not overwrite the stored JWS or its marker")
    }

    func testFallbackSignedWithRotatedKeyVerifiesAgainstKeyList() throws {
        // The fallback was baked after the signing-key rotation. The installed app trusts both
        // keys, and the JWS kid selects the new one.
        let oldKeys = JWSTestHelper.generateKeyPair()
        let newKeys = JWSTestHelper.generateKeyPair()
        let newKid = CryptoService.keyIdentifier(forPublicKey: newKeys.publicKeyBase64)
        let now = Int(Date().timeIntervalSince1970)
        let jws = try JWSTestHelper.createSignedFingerprint(
            domain: "api.example.com",
            pins: [SPKIFixtures.leafPin],
            privateKey: newKeys.privateKey,
            iat: now,
            exp: now + 3_600,
            kid: newKid
        )
        let store = InMemoryPinsetStore()
        DynamicPinning.installStoreForTesting(store)
        DynamicPinning.installFallbackSourceForTesting(
            StubFallbackPinsetSource(["api.example.com": jws])
        )

        initialize(publicKeys: [oldKeys.publicKeyBase64, newKeys.publicKeyBase64], domains: ["api.example.com"])

        XCTAssertEqual(decision(forHost: "api.example.com"), .allow)
        XCTAssertNil(store.load(domain: "api.example.com"),
                     "The bundled fallback is applied in memory, not persisted")
    }

    // MARK: - Bundled document format

    func testBundledSourceDecodesDomainToJWSObject() {
        let data = """
        {
          "API.Example.COM.": "token-a",
          "*.cdn.example.com": "token-b",
          "empty.example.com": "   "
        }
        """.data(using: .utf8)!

        let document = BundledFallbackPinsetSource.decode(data)

        XCTAssertEqual(document?["api.example.com"], "token-a")
        XCTAssertEqual(document?["*.cdn.example.com"], "token-b")
        XCTAssertNil(document?["empty.example.com"], "Empty tokens must be dropped")
    }

    // MARK: - Helpers

    private func initialize(publicKey: String, domains: [String]) {
        DynamicPinning.initialize(
            signingPublicKey: publicKey,
            pinningServiceURL: serviceURL,
            domains: domains
        )
    }

    private func initialize(publicKeys: [String], domains: [String]) {
        DynamicPinning.initialize(
            signingPublicKeys: publicKeys,
            pinningServiceURL: serviceURL,
            domains: domains
        )
    }

    private func decision(forHost host: String) -> PinningSessionDelegate.AuthorizationDecision? {
        return DynamicPinning.delegateForTesting?.decision(
            forHost: host,
            chain: [SPKIFixtures.leaf]
        )
    }
}

/// A fallback source backed by a literal domain → JWS map.
private final class StubFallbackPinsetSource: FallbackPinsetSource {

    private let tokens: [String: String]

    init(_ tokens: [String: String] = [:]) {
        var normalized: [String: String] = [:]
        for (domain, jws) in tokens {
            normalized[normalizedPinsetDomain(domain)] = jws
        }
        self.tokens = normalized
    }

    func jws(forDomain domain: String) -> String? {
        return fallbackJWS(forDomain: domain, in: tokens)
    }
}
