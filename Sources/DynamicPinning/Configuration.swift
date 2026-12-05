//
//  Configuration.swift
//  DynamicPinning
//
//  Created by Artem Melnik on 17.10.2025.
//

import Foundation

/// Holds the SDK's configuration, provided during initialization.
internal struct Configuration {
    /// Trust anchors for pinset JWS verification, as Base64-encoded SPKI keys.
    ///
    /// More than one key is supported so signing keys can rotate: a pinset selects its key by
    /// the JWS `kid` (the first 8 hex characters of SHA-256 over the key's SPKI DER).
    let signingPublicKeys: [String]
    let pinningServiceURL: URL
    let domains: [String]
    let includeBackupPins: Bool
}
