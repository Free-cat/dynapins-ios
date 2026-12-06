import CryptoKit
import Foundation

@testable import DynamicPinning

/// Test helper for generating real ES256-signed JWS tokens for testing.
///
/// This helper generates a P-256 key pair and signs payloads using ES256,
/// producing valid JWS tokens that can be verified by CryptoService.
@available(iOS 14.0, macOS 10.15, *)
final class JWSTestHelper {
    
    /// A test key pair for signing JWS tokens
    struct TestKeyPair {
        let privateKey: P256.Signing.PrivateKey
        let publicKey: P256.Signing.PublicKey
        
        /// Base64-encoded public key in SPKI format (compatible with CryptoService)
        var publicKeyBase64: String {
            return publicKey.derRepresentation.base64EncodedString()
        }
    }
    
    /// Generate a new ES256 key pair for testing
    static func generateKeyPair() -> TestKeyPair {
        let privateKey = P256.Signing.PrivateKey()
        return TestKeyPair(
            privateKey: privateKey,
            publicKey: privateKey.publicKey
        )
    }
    
    /// Sign a JWS payload with the given private key
    ///
    /// - Parameters:
    ///   - payload: The payload to sign (will be JSON-encoded)
    ///   - privateKey: The P-256 private key to sign with
    ///   - kid: Optional key ID to include in the header
    /// - Returns: A compact JWS string (header.payload.signature)
    static func signJWS(
        payload: [String: Any],
        privateKey: P256.Signing.PrivateKey,
        kid: String? = nil
    ) throws -> String {
        var header: [String: Any] = ["alg": "ES256", "typ": "JWT"]
        if let kid = kid {
            header["kid"] = kid
        }
        
        let headerData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
        let payloadData = try JSONSerialization.data(withJSONObject: payload)
        let signingInput = base64URL(headerData) + "." + base64URL(payloadData)
        let signature = try privateKey.signature(for: Data(signingInput.utf8))
        return signingInput + "." + base64URL(signature.rawRepresentation)
    }
    
    /// Create a valid fingerprint payload for testing
    ///
    /// - Parameters:
    ///   - domain: The domain for the fingerprint
    ///   - pins: Array of pin hashes
    ///   - iat: Issued at timestamp (defaults to now)
    ///   - exp: Expiration timestamp (defaults to now + 1 hour)
    ///   - ttlSeconds: TTL in seconds (defaults to 3600)
    /// - Returns: A dictionary suitable for JWS payload
    static func createFingerprintPayload(
        domain: String,
        pins: [String],
        iat: Int? = nil,
        exp: Int? = nil,
        ttlSeconds: Int = 3600
    ) -> [String: Any] {
        let now = Int(Date().timeIntervalSince1970)
        return [
            "domain": domain,
            "pins": pins,
            "iat": iat ?? now,
            "exp": exp ?? (now + 3600),
            "ttl_seconds": ttlSeconds
        ]
    }
    
    /// Create a signed JWS token with fingerprint data
    ///
    /// - Parameters:
    ///   - domain: The domain for the fingerprint
    ///   - pins: Array of pin hashes
    ///   - privateKey: The private key to sign with
    ///   - iat: Issued at timestamp (defaults to now)
    ///   - exp: Expiration timestamp (defaults to now + 1 hour)
    ///   - kid: Optional key ID
    /// - Returns: A valid signed JWS token
    static func createSignedFingerprint(
        domain: String,
        pins: [String],
        privateKey: P256.Signing.PrivateKey,
        iat: Int? = nil,
        exp: Int? = nil,
        kid: String? = nil
    ) throws -> String {
        let payload = createFingerprintPayload(
            domain: domain,
            pins: pins,
            iat: iat,
            exp: exp
        )
        return try signJWS(payload: payload, privateKey: privateKey, kid: kid)
    }
    
    /// Base64URL encoding without padding, as required by JWS compact serialization.
    private static func base64URL(_ data: Data) -> String {
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// Fixed clock for deterministic timestamp testing
@available(iOS 14.0, macOS 10.15, *)
final class FixedClock {
    private let fixedTime: Int
    
    init(timestamp: Int) {
        self.fixedTime = timestamp
    }
    
    /// Returns the fixed timestamp
    func now() -> Int {
        return fixedTime
    }
    
    /// Create a fixed clock at the current time
    static func atCurrentTime() -> FixedClock {
        return FixedClock(timestamp: Int(Date().timeIntervalSince1970))
    }
    
    /// Create a fixed clock at a specific date
    static func at(year: Int, month: Int, day: Int, hour: Int = 12) -> FixedClock {
        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.timeZone = TimeZone(identifier: "UTC")
        
        let calendar = Calendar(identifier: .gregorian)
        let date = calendar.date(from: components) ?? Date()
        return FixedClock(timestamp: Int(date.timeIntervalSince1970))
    }
}
