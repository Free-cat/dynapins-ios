# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue. Use
[GitHub private security advisories](https://github.com/Free-cat/dynapins-ios/security/advisories/new)
to report a problem privately.

Include the affected version, a reproduction or proof of concept, and the impact you expect.
We aim to acknowledge reports within 3 business days.

## Scope

In scope:

- Signature verification or pin-match bypasses
- Pin-set rollback or replay
- Downgrade to default TLS validation for a configured host
- Secret leakage through logs, events or Keychain data

Out of scope:

- Jailbreak/tamper resistance (RASP) against a modified app binary
- Vulnerabilities in Apple's TLS stack, URLSession or the backend
- Denial of service against the pin service itself

## Design invariants

The SDK must fail closed. Any error while loading, verifying, or applying a pin set for a
configured host rejects the connection; it never falls back to unpinned TLS. The SDK has no
third-party runtime dependencies: JWS parsing and ES256 verification use CryptoKit directly and
reject any algorithm other than `ES256`.

## Supported versions

The latest `0.x` release receives security fixes. Pre-release versions are unsupported.
