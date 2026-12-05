@testable import DynamicPinning
import CryptoKit
import Security
import XCTest

/// Tests for the DER SPKI parser and pin computation.
final class SPKITests: XCTestCase {

    func testECLeafPinMatchesExpectedValue() {
        XCTAssertEqual(spkiPin(SPKIFixtures.leaf), SPKIFixtures.leafPin)
    }

    func testRSAIntermediatePinMatchesExpectedValue() {
        XCTAssertEqual(spkiPin(SPKIFixtures.intermediate), SPKIFixtures.intermediatePin)
    }

    func testRogueLeafPinMatchesExpectedValue() {
        XCTAssertEqual(spkiPin(SPKIFixtures.rogueLeaf), SPKIFixtures.rogueLeafPin)
    }

    func testSpkiDERIsASequenceAndHashesToThePin() throws {
        let spki = try XCTUnwrap(spkiDER(SPKIFixtures.leaf))
        XCTAssertEqual(spki.first, 0x30, "SPKI must start with a DER SEQUENCE tag")
        XCTAssertGreaterThan(spki.count, 60, "SPKI should hold an algorithm identifier and key")

        let expected = Data(SHA256.hash(data: spki)).base64EncodedString()
        XCTAssertEqual(spkiPin(SPKIFixtures.leaf), expected)
    }

    func testPinsAreStandardBase64() throws {
        for pin in [SPKIFixtures.leafPin, SPKIFixtures.intermediatePin, SPKIFixtures.rogueLeafPin] {
            XCTAssertTrue(pin.hasSuffix("="), "Pin should be padded standard base64: \(pin)")
            XCTAssertEqual(Data(base64Encoded: pin)?.count, 32, "Pin should decode to a 32-byte SHA-256 digest")
        }
    }

    func testDifferentCertificatesProduceDifferentPins() {
        XCTAssertNotEqual(SPKIFixtures.leafPin, SPKIFixtures.rogueLeafPin)
        XCTAssertNotEqual(SPKIFixtures.leafPin, SPKIFixtures.intermediatePin)
    }

    func testCertificateChainSnapshotIsLeafFirst() throws {
        let certificates = [SPKIFixtures.leaf, SPKIFixtures.intermediate] as CFArray
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(certificates, SecPolicyCreateBasicX509(), &trust)
        XCTAssertEqual(status, errSecSuccess)

        let chain = certificateChain(try XCTUnwrap(trust))
        XCTAssertEqual(chain.count, 2)
        XCTAssertEqual(spkiPin(chain[0]), SPKIFixtures.leafPin)
        XCTAssertEqual(spkiPin(chain[1]), SPKIFixtures.intermediatePin)
    }
}
