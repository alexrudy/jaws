#![cfg(feature = "hmac")]

use jaws::algorithms::hmac::{Hmac, HmacKey};
use jaws::algorithms::SignatureBytes;
use jaws::key::{JsonWebKey, SerializePublicJWK};
use jaws::Token;
use sha2::Sha256;

fn key() -> Hmac<Sha256> {
    Hmac::new(HmacKey::from(b"0123456789abcdef0123456789abcdef".to_vec()))
}

#[test]
fn deriving_jwk_from_an_hmac_key_fails_to_sign() {
    let mut token = Token::compact((), ());
    token.header_mut().key().derived();
    assert!(token.sign::<_, SignatureBytes>(&key()).is_err());
}

#[test]
fn hmac_key_still_signs_with_derived_thumbprint() {
    let mut token = Token::compact((), ());
    token.header_mut().thumbprint_sha256().derived();
    assert!(token.sign::<_, SignatureBytes>(&key()).is_ok());
}

#[test]
fn hmac_key_has_no_public_jwk() {
    assert!(key().to_public_jwk().is_err());
}

#[test]
#[should_panic(expected = "no public JWK")]
fn building_a_public_jwk_from_an_hmac_key_panics() {
    JsonWebKey::build_public(&key());
}
