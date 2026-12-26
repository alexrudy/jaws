# Changelog

## Unreleased

## [3.0.0](https://github.com/alexrudy/jaws/compare/v2.1.2...v3.0.0) - 2026-12-25

JAWS 3.0 fixes two security problems, follows the JOSE RFCs more closely, verifies tokens with JWK Sets, and adds post-quantum signatures. It has breaking changes. These notes compare it with 2.1.2.

### Security

- A header could publish an HMAC secret. Deriving `jwk` from an HMAC signing key wrote the key itself into the token. Deriving now fails for symmetric keys, as does `public_key()` on a symmetric JWK. If you sent such tokens, replace the secret.
- A malformed JWK Set could make the parser loop forever.

### Breaking changes

#### Tokens and headers

- `FlatUnprotected` reads and writes the unprotected header as `header` (RFC 7515 §7.2.2), not `unprotected`. The `unprotected` member written by 2.x is no longer read.
- `Flat` refuses a token with a non-empty unprotected header instead of dropping it.
- Verification refuses any token with a `crit` or `b64` header parameter, since JAWS implements no header extensions.
- `x5t` and `x5t#S256` are certificate thumbprints, so they can no longer be derived from the signing key. Set them with `Some(CertificateThumbprint::from_der(&der))`.
- `Certificate` now holds the DER bytes of a certificate.
- `TokenVerifyingError` is now a struct that returns the unverified token along with a `TokenVerifyingErrorKind`.
- Header accessor methods have new signatures, and the references they return live as long as the token's header.
- The deprecated `Verified` alias is removed. Use `Signed`.

#### Claims

- Claims are behind the `claims` feature. It is on by default, so add it if you disable default features.
- Timestamps use `jiff` instead of `chrono`.
- The default `aud` type is `Audience`, which holds one string or several.

#### Keys and signers

- `TokenSigner` and `RandomizedTokenSigner` no longer require `SerializePublicJWK`. They have a `public_jwk()` method, which fails unless the implementation provides it.
- The blanket `SerializePublicJWK` implementation for keypairs is replaced by implementations for each asymmetric key type.
- `BuildFromKey` is replaced by `BuildFromPublicKey`.
- The `key` field of `Restricted` is now `inner`.
- The `ed25519` feature and the `EdDSA` web key variants are removed. EdDSA was never implemented.

#### Build

- JAWS uses the Rust 2024 edition and needs Rust 1.88 or newer.

### Added

- Verify tokens with a `JwkSet`: by key ID, by trying each suitable key, or by key ID with that as a fallback. This also works with a restricted key set.
- ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures (RFC 9964), including `AKP` JSON Web Keys, behind the `ml-dsa` feature.
- Timestamp validation for registered claims.
- `Token::unprotected()` returns the unprotected header of a flat token.

### Changed

- `ClaimValidationError` is `#[non_exhaustive]`.
- Crates re-exported in `jaws::crypto` may get incompatible upgrades in minor releases.

### Fixed

- A parsed token keeps its signed bytes, so rendering it again no longer breaks the signature.
- Headers with an `x5c` certificate chain parse.
- JWK Sets with members other than `keys` parse.
- Registered claims accept an array `aud` and fractional timestamps.
- Base64 types and payloads deserialize from owned strings, for example with `serde_json::from_value`.
- A flat token may omit the unprotected header, and an empty one is not written.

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
