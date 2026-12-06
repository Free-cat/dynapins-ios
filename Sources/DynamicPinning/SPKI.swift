import CryptoKit
import Foundation
import Security

/// A parsed DER TLV (tag, length, value) entry.
///
/// `body` covers the value bytes only; `whole` covers the tag, length and value.
private struct TLV {
    let tag: UInt8
    let body: Range<Int>
    let whole: Range<Int>
}

/// Parses a single DER TLV starting at `start` and ending before `end`.
private func parseTLV(_ der: [UInt8], _ start: Int, _ end: Int) -> TLV? {
    guard start + 2 <= end else { return nil }
    let tag = der[start]
    var i = start + 1
    var len = Int(der[i])
    i += 1
    if len & 0x80 != 0 {
        let lengthBytes = len & 0x7F
        guard (1...4).contains(lengthBytes), i + lengthBytes <= end else { return nil }
        len = 0
        for _ in 0..<lengthBytes {
            len = (len << 8) | Int(der[i])
            i += 1
        }
    }
    guard i + len <= end else { return nil }
    return TLV(tag: tag, body: i..<i + len, whole: start..<i + len)
}

/// Extracts the DER-encoded SubjectPublicKeyInfo (SPKI) from a certificate.
///
/// A certificate is `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }`
/// and the TBSCertificate carries an optional `[0]` version, then serial number, signature
/// algorithm, issuer, validity and subject. Skipping those six fields leaves the SPKI.
///
/// - Parameter cert: The certificate to inspect.
/// - Returns: The SPKI bytes, or `nil` when the certificate cannot be parsed.
func spkiDER(_ cert: SecCertificate) -> Data? {
    guard let data = SecCertificateCopyData(cert) as Data? else { return nil }
    let der = [UInt8](data)
    guard let outer = parseTLV(der, 0, der.count), outer.tag == 0x30,
          let tbs = parseTLV(der, outer.body.lowerBound, outer.body.upperBound), tbs.tag == 0x30 else {
        return nil
    }
    var offset = tbs.body.lowerBound
    if let versionField = parseTLV(der, offset, tbs.body.upperBound), versionField.tag == 0xA0 {
        offset = versionField.whole.upperBound
    }
    for _ in 0..<5 {
        guard let field = parseTLV(der, offset, tbs.body.upperBound) else { return nil }
        offset = field.whole.upperBound
    }
    guard let spki = parseTLV(der, offset, tbs.body.upperBound), spki.tag == 0x30 else { return nil }
    return Data(der[spki.whole])
}

/// Computes the Dynapins **Pin** for a certificate: `base64(SHA256(SPKI))`.
///
/// - Parameter cert: The certificate to pin.
/// - Returns: The standard base64-encoded (with padding) SHA-256 digest of the SPKI,
///   or `nil` when the certificate cannot be parsed.
func spkiPin(_ cert: SecCertificate) -> String? {
    guard let spki = spkiDER(cert) else { return nil }
    return Data(SHA256.hash(data: spki)).base64EncodedString()
}

/// Snapshots the certificate chain of a trust object into a plain array.
///
/// The legacy `SecTrustGetCertificateAtIndex` API is not thread-safe, so the chain is
/// copied while the trust object is still owned by the caller.
///
/// - Parameter trust: The Trust object to read.
/// - Returns: The certificates in leaf-first order. Empty when no chain is available.
@available(iOS 14.0, macOS 11.0, *)
func certificateChain(_ trust: SecTrust) -> [SecCertificate] {
    if #available(iOS 15.0, macOS 12.0, *) {
        return (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
    }

    let count = SecTrustGetCertificateCount(trust)
    var chain: [SecCertificate] = []
    chain.reserveCapacity(count)
    for index in 0..<count {
        if let certificate = SecTrustGetCertificateAtIndex(trust, index) {
            chain.append(certificate)
        }
    }
    return chain
}
