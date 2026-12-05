import Foundation

/// A pinning verdict reported through the observability hook.
///
/// Events deliberately carry only the host and, for failures, a coarse reason. They never
/// contain certificate material, pins or request data, so they can be forwarded to logging
/// or telemetry without leaking sensitive information.
public enum PinningEvent: Equatable {
    /// The connection to `host` was authorized (pin matched, or observe-only allowed it).
    case success(host: String)

    /// The connection to `host` was denied or would have been denied in strict mode.
    case failure(host: String, reason: PinningFailureReason)
}

/// The coarse reason a pinning verdict failed.
public enum PinningFailureReason: Equatable {
    /// The presented leaf certificate's pin was not in the domain's pinset.
    case pinMismatch

    /// The host is configured but no usable pinset was available (yet).
    case noPinset

    /// TLS chain, hostname or expiry validation failed. This is never bypassed.
    case tlsFailure
}
