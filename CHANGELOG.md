# Changelog

## Unreleased

## [3.0.0-rc2.1](https://github.com/alexrudy/jaws/compare/v3.0.0-rc2...v3.0.0-rc2.1) - 2026-12-25

### Other

- Merge pull request #93 from alexrudy/chore/cleanups
- Document cyrpto caveats
- Clean up unused features
- Fix handling of flat formats
- Merge pull request #91 from alexrudy/bugfix/borrowed-strings
- Fix payload serde support, and test all b64 serde types
- Merge pull request #90 from alexrudy/bugfix/standard-claims
- Properly support owned and borrowed strings in Base64 deserializers
- Fix handling of X509 certificate fields
- Fix hhandling of default claims
- Merge pull request #88 from alexrudy/feat/crit-extensions
- Reject unknown/unsupported extensions
- JWKS with unknown keys in the top level object are accepted.
- No longer renders symmetric keys as public JWKs
- Merge pull request #83 from alexrudy/bugfix/re-rendered
- Ensure that re-rendered tokens round-trip with their signatures.
- When decoding JWKS, decode each key as a Value type first, and

### Removed

- The `ed25519` feature and the `EdDSA` variants of the web key enums. EdDSA was never implemented, and using these variants could panic.
- The deprecated `Verified` alias. Use `Signed` instead.

### Changed

- `ClaimValidationError` is now `#[non_exhaustive]`.

### Fixed

- Tokens are refused when their header has a `crit` parameter or a `b64` parameter, since JAWS implements no header extensions (RFC 7515 §4.1.11). Previously these were ignored, so a token with `"crit":["b64"],"b64":false` could verify.
- Headers with an `x5c` certificate chain parse. Each certificate is kept as its DER bytes (`Certificate::new` and `Certificate::as_der`).
- `x5t` and `x5t#S256` are no longer derived from the signing key, because the key does not provide the certificate they hash. The header holds a new `CertificateThumbprint`, which is separate from the RFC 7638 `Thumbprint` used for JWKs. `thumbprint()` and `thumbprint_sha256()` now take an `Option`, and `derived()` is gone for these fields. Set them with `Some(CertificateThumbprint::from_der(&der))`.
- The flat JSON format (`FlatUnprotected`) reads and writes the unprotected header as the `header` member, as RFC 7515 §7.2.2 specifies. Previously it used `unprotected`, so standard flat tokens failed to parse with "missing header".
- `Flat` discards an empty `header` member (`null` or `{}`) and refuses a non-empty one, rather than dropping data silently.
- `FlatUnprotected` omits the `header` member when the unprotected header is empty, and accepts a token without one, as RFC 7515 §7.2.1 specifies.
- `Token::unprotected()` returns the unprotected header of a parsed flat token.

## [3.0.0-rc2](https://github.com/alexrudy/jaws/compare/v3.0.0-rc1...v3.0.0-rc2) - 2026-12-08

### Added

- Macro table for web keys
- Post-quantum signatures with ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964), including `AKP` JSON Web Keys, behind the new `ml-dsa` feature.

## [3.0.0-rc1](https://github.com/alexrudy/jaws/compare/v2.1.2...v3.0.0-rc1) - 2026-11-22

- JWK Sets can validate tokens by ID, by guessing, or by ID with a guess fallback.
- `Restrict<JWKSet<_>>` works as expected.
- Header lifetimes are fixed to match the lifetime of the token.
- Put registered claims behind the `claims` feature (on by default)
- Use `jiff` for timestamp support in claims

### Other

- Rust Edition 2024

## [2.1.2](https://github.com/alexrudy/jaws/compare/v2.1.1...v2.1.2) - 2026-11-22

### Other

- remove unnecessary serde bounds

## [2.1.1](https://github.com/alexrudy/jaws/compare/v2.1.0...v2.2.0) - 2026-11-21

### Fixed

- JWK Set skips unknown/invalid keys

## [2.1.0](https://github.com/alexrudy/jaws/compare/v2.0.1...v2.1.0) - 2026-11-21

- Support for JSON Web Key Sets (RFC 7517)
- PrivateJWKey and PublicJWKey types to represent JWKs
- SigningJWKey and VerifyingJWKey types to represent JWKs with signature algorithms
- Better types for algorithms, key types, and SHA algorithms
- Support for the `none` algorithm for JWS

### Bugfixes
- EC keys serialize `d` correctly
- PSS private keys correctly include private parameters
- HMAC Key serializes octets correctly
- JWK Error is now `#[non_exhaustive]`

## [2.0.1](https://github.com/alexrudy/jaws/compare/v2.0.0...v2.0.1) - 2026-11-10

### Other

- Bump RSA to released version 0.10

## [2.0.0](https://github.com/alexrudy/jaws/compare/v1.0.5...v2.0.0) - 2026-09-26

### Added

- *(token)* Unify the Verified and Signed types

## [1.0.5](https://github.com/alexrudy/jaws/compare/v1.0.4...v1.0.5) - 2026-09-25

## [1.0.4](https://github.com/alexrudy/jaws/compare/v1.0.3...v1.0.4) - 2026-06-05

## [1.0.3](https://github.com/alexrudy/jaws/compare/v1.0.2...v1.0.3) - 2026-01-25

## [1.0.2](https://github.com/alexrudy/jaws/compare/v1.0.1...v1.0.2) - 2025-12-10

## [1.0.1](https://github.com/alexrudy/jaws/releases/tag/1.0.1)

Every patch will bump dependencies as appropriate.

### Bugfixes and Improvements
- [PR#29](https://github.com/alexrudy/jaws/pull/29) Fixed misspelled feature configuration items.
