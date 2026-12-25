//! X.509 header parameters (`x5c`, `x5t`, `x5t#S256`) round-trip through JAWS, and
//! JAWS never derives certificate thumbprints from a signing key, because it does not
//! have the certificate.

#![cfg(feature = "claims")]

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use jaws::Compact;
use jaws::RegisteredClaims;
#[cfg(feature = "hmac")]
use jaws::algorithms::SignatureBytes;
#[cfg(feature = "hmac")]
use jaws::algorithms::hmac::{Hmac, HmacKey};
use jaws::jose::CertificateThumbprint;
use jaws::token::{Unsigned, Unverified};
use serde_json::json;
use sha1::{Digest, Sha1};
use sha2::Sha256;

type Claims = jaws::Claims<serde_json::Value, (), String, (), ()>;
type Token<S> = jaws::Token<Claims, S, Compact>;

fn claims() -> Claims {
    Claims {
        registered: RegisteredClaims {
            subject: "1234567890".to_string().into(),
            ..Default::default()
        },
        claims: json!({}),
    }
}

#[cfg(feature = "hmac")]
fn secret_signer() -> Hmac<Sha256> {
    Hmac::new(HmacKey::from(b"a test secret".to_vec()))
}

/// The decoded JOSE header from the first segment of a compact token.
#[cfg(feature = "hmac")]
fn header_of(rendered: &str) -> serde_json::Value {
    let segment = rendered.split('.').next().unwrap();
    serde_json::from_slice(&Base64UrlUnpadded::decode_vec(segment).unwrap()).unwrap()
}

/// A compact token with the given JOSE header and a fixed payload.
fn compact_with_header(header: serde_json::Value) -> String {
    let header = Base64UrlUnpadded::encode_string(header.to_string().as_bytes());
    let payload = Base64UrlUnpadded::encode_string(br#"{"sub":"1234567890"}"#);
    format!("{header}.{payload}.c2ln")
}

#[test]
fn x5c_header_parses() {
    // Standard base64 (not base64url) DER certificates, as RFC 7515 section 4.1.6 requires.
    let certs = [
        Base64::encode_string(b"first certificate DER"),
        Base64::encode_string(b"second certificate DER"),
    ];
    let raw = compact_with_header(json!({ "alg": "RS256", "x5c": certs }));

    let parsed: Token<Unverified<()>> = raw.parse().expect("x5c header should parse");
    let chain = parsed
        .header()
        .certificate_chain()
        .expect("x5c should be present");
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].as_der(), b"first certificate DER");
    assert_eq!(chain[1].as_der(), b"second certificate DER");
}

#[test]
fn x5c_is_rendered_back_as_standard_base64() {
    let cert = Base64::encode_string(b"a certificate");
    let raw = compact_with_header(json!({ "alg": "RS256", "x5c": [cert] }));

    let parsed: Token<Unverified<()>> = raw.parse().unwrap();
    let chain = parsed.header().certificate_chain().unwrap();
    let rendered = serde_json::to_value(&chain[0]).unwrap();
    assert_eq!(rendered, json!(cert));
}

#[test]
fn x5c_rejects_invalid_base64() {
    let raw = compact_with_header(json!({ "alg": "RS256", "x5c": ["not base64!"] }));
    assert!(raw.parse::<Token<Unverified<()>>>().is_err());
}

#[test]
fn x5t_is_the_digest_of_the_certificate_der() {
    // The thumbprint of a certificate is the digest of its DER encoding, not of a JWK.
    let der = b"a certificate in DER form";
    let expected = Base64UrlUnpadded::encode_string(&Sha1::digest(der));
    assert_eq!(
        CertificateThumbprint::<Sha1>::from_der(der).as_str(),
        expected
    );
    let expected256 = Base64UrlUnpadded::encode_string(&Sha256::digest(der));
    assert_eq!(
        CertificateThumbprint::<Sha256>::from_der(der).as_str(),
        expected256
    );
}

#[cfg(feature = "hmac")]
#[test]
fn x5t_explicit_value_is_rendered_as_given() {
    let mut token: Token<Unsigned<()>> = Token::compact((), claims());
    let explicit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    *token.header_mut().thumbprint() =
        Some(CertificateThumbprint::<Sha1>::new(explicit.to_owned()));

    let signed = token.sign::<_, SignatureBytes>(&secret_signer()).unwrap();
    let header = header_of(&signed.rendered().unwrap());
    assert_eq!(header["x5t"], json!(explicit));
    assert!(header.get("x5t#S256").is_none(), "header: {header}");
}

#[cfg(feature = "hmac")]
#[test]
fn x5t_is_not_derived_from_the_signing_key() {
    // Only the JWK thumbprint of a key is derivable. A certificate thumbprint needs the
    // certificate itself, so neither `x5t` nor `x5t#S256` is ever filled in for a signer.
    let token: Token<Unsigned<()>> = Token::compact((), claims());
    let signed = token.sign::<_, SignatureBytes>(&secret_signer()).unwrap();
    let header = header_of(&signed.rendered().unwrap());
    assert!(header.get("x5t").is_none(), "header: {header}");
    assert!(header.get("x5t#S256").is_none(), "header: {header}");
}
