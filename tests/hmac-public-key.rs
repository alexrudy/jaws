//! HMAC keys are symmetric: their only JWK form contains the secret. They must never
//! appear in a published header, even when the header asks for the signing key to be
//! derived.

#![cfg(all(feature = "hmac", feature = "claims"))]

use base64ct::{Base64UrlUnpadded, Encoding};
use jaws::Compact;
use jaws::RegisteredClaims;
use jaws::algorithms::AlgorithmIdentifier;
use jaws::algorithms::SignatureBytes;
use jaws::algorithms::hmac::{Hmac, HmacKey};
use jaws::key::{IntoSigningKey, JsonWebKeyError, PrivateWebKey};
use jaws::token::{Unsigned, Unverified};
use serde_json::json;
use sha2::Sha256;

const SECRET: &[u8] = b"an HMAC secret that must never appear in a published header";

type Claims = jaws::Claims<serde_json::Value, (), String, (), ()>;
type Token<S> = jaws::Token<Claims, S, Compact>;

fn unsigned_token() -> Token<Unsigned<()>> {
    let claims = Claims {
        registered: RegisteredClaims {
            subject: "1234567890".to_string().into(),
            ..Default::default()
        },
        claims: json!({ "admin": true }),
    };
    Token::compact((), claims)
}

fn secret_signer() -> Hmac<Sha256> {
    Hmac::new(HmacKey::from(SECRET.to_vec()))
}

/// The decoded JOSE header, from the first segment of a compact token.
fn header_of(rendered: &str) -> serde_json::Value {
    let segment = rendered.split('.').next().unwrap();
    let bytes = Base64UrlUnpadded::decode_vec(segment).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn symmetric_private_key_has_no_public_key() {
    let key = PrivateWebKey::HMac(HmacKey::from(SECRET.to_vec()));
    assert!(matches!(
        key.public_key(),
        Err(JsonWebKeyError::NoPublicKey)
    ));
}

#[test]
fn derived_jwk_is_refused_for_hmac_signer() {
    let mut token = unsigned_token();
    token.header_mut().key().derived();
    assert!(token.sign::<_, SignatureBytes>(&secret_signer()).is_err());
}

#[test]
fn derived_jwk_is_refused_for_hmac_web_key() {
    // The path from the bug report: a private HMAC key, signing with `derived()`.
    let signer = PrivateWebKey::HMac(HmacKey::from(SECRET.to_vec()))
        .into_signing_key(AlgorithmIdentifier::HS256)
        .unwrap();

    let mut token = unsigned_token();
    token.header_mut().key().derived();
    assert!(token.sign::<_, SignatureBytes>(&signer).is_err());
}

#[test]
fn derived_thumbprint_is_refused_for_hmac_signer() {
    // A thumbprint of an `oct` key is a hash of the secret, so it is refused too.
    let mut token = unsigned_token();
    token.header_mut().thumbprint_sha256().derived();
    assert!(token.sign::<_, SignatureBytes>(&secret_signer()).is_err());
}

#[test]
fn hmac_token_without_derived_fields_does_not_publish_the_secret() {
    let signed = unsigned_token()
        .sign::<_, SignatureBytes>(&secret_signer())
        .unwrap();
    let rendered = signed.rendered().unwrap();

    let header = header_of(&rendered);
    assert!(header.get("jwk").is_none(), "header: {header}");
    assert!(header.get("kid").is_none(), "header: {header}");
    assert!(
        !rendered.contains(&Base64UrlUnpadded::encode_string(SECRET)),
        "the encoded secret appears in the token"
    );

    // The token still verifies with the shared secret.
    let parsed: Token<Unverified<()>> = rendered.parse().unwrap();
    assert!(parsed.verify::<_, SignatureBytes>(&secret_signer()).is_ok());
}
