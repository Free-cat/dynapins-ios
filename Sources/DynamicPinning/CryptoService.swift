import CryptoKit
import Foundation
import JOSESwift
import Security

/// Service for cryptographic operations including JWT verification and hashing.
@available(iOS 14.0, macOS 10.15, *)
internal final class CryptoService {
    
    /// Clock function for getting current timestamp (injectable for testing)
    private let currentTimestamp: () -> Int
    
    /// Initialize with default clock (current time)
    init() {
        self.currentTimestamp = { Int(Date().timeIntervalSince1970) }
    }
    
    /// Initialize with custom clock for testing
    init(currentTimestamp: @escaping () -> Int) {
        self.currentTimestamp = currentTimestamp
    }
    
    /// Errors that can occur during cryptographic operations
    enum CryptoError: Error {
        case invalidPublicKey
        case invalidSignature
        case signatureVerificationFailed
        case invalidJWSFormat
        case tokenExpired
        case invalidTimestamp
        case invalidAlgorithm
        case missingClaims
        case domainMismatch(expected: String, actual: String)
    }
    
    /// Represents the JWS payload structure from the backend
    struct JWSPayload: Codable {
        let domain: String
        let pins: [String]
        let iat: Int
        let exp: Int
        let ttlSeconds: Int
        
        private enum CodingKeys: String, CodingKey {
            case domain, pins, iat, exp
            case ttlSeconds = "ttl_seconds"
        }
    }
    
    /// Verifies a JWS token with a single trust anchor.
    ///
    /// Convenience for callers and tests that configure exactly one signing key. It delegates to
    /// the multi-key variant, so `kid` selection and every claim check behave identically.
    ///
    /// - Parameters:
    ///   - jwsString: The JWS token in compact serialization format
    ///   - publicKey: The ECDSA P-256 public key as a Base64-encoded string (SPKI format)
    ///   - expectedDomain: The domain we requested pins for (optional, but recommended for security)
    ///   - allowExpired: Skip only the `exp` check. Used to read the `iat` anti-rollback marker
    ///     from a genuinely signed but already expired pinset. The signature, algorithm, domain
    ///     and `iat` sanity check are still enforced.
    /// - Returns: The decoded and validated payload
    /// - Throws: `CryptoError` if verification fails
    func verifyJWS(
        jwsString: String,
        publicKey: String,
        expectedDomain: String? = nil,
        allowExpired: Bool = false
    ) throws -> JWSPayload {
        return try verifyJWS(
            jwsString: jwsString,
            publicKeys: [publicKey],
            expectedDomain: expectedDomain,
            allowExpired: allowExpired
        )
    }

    /// Verifies a JWS token against a set of trust anchors and returns the decoded payload.
    ///
    /// This function:
    /// - Parses the JWS compact serialization format
    /// - Selects a trust anchor by the JWS `kid` when one matches, otherwise tries each key
    /// - Validates the signature using the selected ECDSA P-256 public key with ES256
    /// - Validates the expiration (exp) claim
    /// - Validates the issued at (iat) claim with ±5 minute clock skew tolerance
    /// - Verifies the algorithm is ES256
    /// - Validates that the payload domain matches the expected domain
    ///
    /// The `kid` on the server is the first 8 hex characters of `SHA-256(SPKI DER)`
    /// (the server's `GenerateKeyID`). A pinset signed after a key rotation therefore verifies
    /// as long as the new key is in the list, without removing the old one from installed apps.
    ///
    /// - Parameters:
    ///   - jwsString: The JWS token in compact serialization format
    ///   - publicKeys: Trust anchors as Base64-encoded SPKI strings, in any order
    ///   - expectedDomain: The domain we requested pins for (optional, but recommended for security)
    ///   - allowExpired: Skip only the `exp` check. Used to read the `iat` anti-rollback marker
    ///     from a genuinely signed but already expired pinset. The signature, algorithm, domain
    ///     and `iat` sanity check are still enforced.
    /// - Returns: The decoded and validated payload
    /// - Throws: `CryptoError` if verification fails
    func verifyJWS(
        jwsString: String,
        publicKeys: [String],
        expectedDomain: String? = nil,
        allowExpired: Bool = false
    ) throws -> JWSPayload {
        let jws = try parseJWS(jwsString)
        let payload = try verifySignature(jws: jws, publicKeys: publicKeys)
        let decodedPayload = try decodePayload(payload)
        try validateTimestamps(decodedPayload, allowExpired: allowExpired)
        try validateDomain(decodedPayload, expectedDomain: expectedDomain)
        return decodedPayload
    }

    /// Computes the pinset `kid` for a Base64-encoded SPKI public key.
    ///
    /// Mirrors the pinning server's `GenerateKeyID`: hex-encode `SHA-256(SPKI DER)` and keep the
    /// first 8 characters. Returns `nil` when the input is not valid Base64.
    static func keyIdentifier(forPublicKey publicKey: String) -> String? {
        guard let data = Data(base64Encoded: publicKey), !data.isEmpty else {
            return nil
        }
        let digest = SHA256.hash(data: data)
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return String(hex.prefix(8))
    }
    
    // MARK: - Private Helper Methods
    
    private func parseJWS(_ jwsString: String) throws -> JWS {
        guard let jws = try? JWS(compactSerialization: jwsString) else {
            throw CryptoError.invalidJWSFormat
        }
        
        // Extract and log kid for observability; it also selects the trust anchor below
        if let kid = jws.header.kid {
            NSLog("[DynamicPinning] JWS token kid: \(kid)")
        }
        
        // Verify algorithm is ES256
        guard jws.header.algorithm == .ES256 else {
            NSLog("[DynamicPinning] Expected ES256, got: \(jws.header.algorithm?.rawValue ?? "unknown")")
            throw CryptoError.invalidAlgorithm
        }
        
        return jws
    }
    
    private func createVerifier(from publicKey: String) throws -> Verifier {
        // Decode the ECDSA P-256 public key from Base64 (SPKI format)
        guard let publicKeyData = Data(base64Encoded: publicKey) else {
            NSLog("[DynamicPinning] Failed to decode public key from Base64")
            throw CryptoError.invalidPublicKey
        }
        
        // Create P256.Signing.PublicKey from DER (SPKI) representation using CryptoKit
        let p256Key: P256.Signing.PublicKey
        do {
            p256Key = try P256.Signing.PublicKey(derRepresentation: publicKeyData)
        } catch {
            NSLog("[DynamicPinning] Failed to create P256 key from DER: \(error)")
            throw CryptoError.invalidPublicKey
        }
        
        // Convert to SecKey using x963 representation for JOSESwift
        let x963Data = p256Key.x963Representation
        var secError: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        
        guard let secKey = SecKeyCreateWithData(x963Data as CFData, attributes as CFDictionary, &secError) else {
            if let error = secError?.takeRetainedValue() {
                NSLog("[DynamicPinning] Failed to create SecKey from x963: \(error)")
            }
            throw CryptoError.invalidPublicKey
        }
        
        // Create EC public key verifier using JOSESwift
        guard let verifier = Verifier(verifyingAlgorithm: .ES256, key: secKey) else {
            NSLog("[DynamicPinning] Failed to create Verifier for ES256")
            throw CryptoError.invalidPublicKey
        }
        
        return verifier
    }
    
    private func verifySignature(jws: JWS, verifier: Verifier) throws -> Payload {
        do {
            return try jws.validate(using: verifier).payload
        } catch {
            NSLog("[DynamicPinning] JWS signature verification failed: \(error)")
            throw CryptoError.signatureVerificationFailed
        }
    }

    /// Verifies the signature against the first trust anchor that can validate it.
    ///
    /// When the JWS carries a `kid` that matches a configured key, that key is authoritative:
    /// only it is tried, so a key that rotated in cannot mask a mismatched `kid`. When the `kid`
    /// is absent or unknown (for example a key that predates `kid`, or a client that has not yet
    /// learned the new key), every configured key is tried until one verifies. Fail closed.
    private func verifySignature(jws: JWS, publicKeys: [String]) throws -> Payload {
        let candidates = keyCandidates(from: publicKeys)
        guard !candidates.isEmpty else {
            NSLog("[DynamicPinning] No usable signing public key configured")
            throw CryptoError.invalidPublicKey
        }

        if let headerKid = jws.header.kid,
           let selected = candidates.first(where: { $0.kid == headerKid }) {
            NSLog("[DynamicPinning] Selected signing key by kid: \(headerKid)")
            let verifier = try createVerifier(from: selected.key)
            return try verifySignature(jws: jws, verifier: verifier)
        }

        if let headerKid = jws.header.kid {
            NSLog("[DynamicPinning] No configured key matches kid '\(headerKid)'; trying all keys")
        }

        var lastError: Error = CryptoError.signatureVerificationFailed
        for candidate in candidates {
            do {
                let verifier = try createVerifier(from: candidate.key)
                return try verifySignature(jws: jws, verifier: verifier)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// Resolves the configured SPKI keys to `(key, kid)` pairs, dropping undecodable entries.
    private func keyCandidates(from publicKeys: [String]) -> [(key: String, kid: String)] {
        return publicKeys.compactMap { publicKey in
            guard let kid = Self.keyIdentifier(forPublicKey: publicKey) else {
                NSLog("[DynamicPinning] Skipping signing key that is not valid Base64")
                return nil
            }
            return (publicKey, kid)
        }
    }
    
    private func decodePayload(_ payload: Payload) throws -> JWSPayload {
        let payloadData = payload.data()
        let decoder = JSONDecoder()
        
        do {
            return try decoder.decode(JWSPayload.self, from: payloadData)
        } catch {
            NSLog("[DynamicPinning] Failed to decode JWS payload: \(error)")
            throw CryptoError.missingClaims
        }
    }
    
    private func validateTimestamps(_ payload: JWSPayload, allowExpired: Bool) throws {
        let now = currentTimestamp()
        let clockSkewTolerance = 300 // 5 minutes

        // Check if token is not expired. Callers may skip only this check when they need the
        // anti-rollback marker from an expired-but-genuine pinset.
        if !allowExpired {
            guard payload.exp > now else {
                NSLog("[DynamicPinning] Token expired: exp=\(payload.exp), now=\(now)")
                throw CryptoError.tokenExpired
            }
        }

        // Check if iat is not too far in the future (with clock skew tolerance)
        guard payload.iat <= now + clockSkewTolerance else {
            NSLog("[DynamicPinning] Token iat too far in future: iat=\(payload.iat), now=\(now)")
            throw CryptoError.invalidTimestamp
        }
    }
    
    private func validateDomain(_ payload: JWSPayload, expectedDomain: String?) throws {
        guard let expectedDomain = expectedDomain else { return }
        
        let normalizedExpected = expectedDomain.lowercased()
        let normalizedActual = payload.domain.lowercased()
        
        // Exact match.
        if normalizedExpected == normalizedActual { return }

        // Wildcard `*.example.com` matches exactly one extra label, with a dot boundary.
        if normalizedActual.hasPrefix("*.") {
            let suffix = String(normalizedActual.dropFirst(2))
            if !suffix.isEmpty, normalizedExpected.hasSuffix("." + suffix) {
                let prefix = normalizedExpected.dropLast(suffix.count + 1)
                if !prefix.isEmpty && !prefix.contains(".") {
                    return
                }
            }
        }

        NSLog("[DynamicPinning] Domain mismatch: expected=\(expectedDomain), actual=\(payload.domain)")
        throw CryptoError.domainMismatch(expected: expectedDomain, actual: payload.domain)
    }
    
}
