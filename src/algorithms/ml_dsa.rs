//! ML-DSA, the post-quantum signature algorithm from [FIPS 204][FIPS204]
//!
//! This module implements the JOSE algorithms `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`,
//! as defined by [RFC 9964][RFC9964], using the [`ml-dsa`](https://crates.io/crates/ml-dsa)
//! crate. It requires the `ml-dsa` feature, which is not enabled by default.
//!
//! <div class="warning">
//!
//! The underlying [`ml-dsa`](https://crates.io/crates/ml-dsa) crate has not been
//! independently audited.
//!
//! </div>
//!
//! Keys are [`ml_dsa::SigningKey`] and
//! [`ml_dsa::VerifyingKey`], parameterized by one of
//! [`MlDsa44`], [`MlDsa65`] or [`MlDsa87`].
//!
//! Signing is deterministic, and uses the empty context string which RFC 9964 requires.
//!
//! # Keys
//!
//! ML-DSA keys use the `AKP` (Algorithm Key Pair) key type. The `alg` member is required,
//! `pub` is the encoded public key, and `priv` is the 32 byte seed.
//!
//! # Size
//!
//! ML-DSA signatures are much larger than those of the other algorithms: 2420, 3309 and
//! 4627 bytes before base64 encoding. Tokens may not fit in HTTP headers or cookies.
//!
//! # Example
//!
//! ```rust
//! use jaws::Token;
//! use jaws::algorithms::SignatureBytes;
//! use jaws::algorithms::ml_dsa::MlDsa44;
//! use jaws::crypto::ml_dsa::SigningKey;
//! use jaws::crypto::signature::Keypair;
//!
//! // The seed must come from a cryptographically secure random number generator.
//! let seed = [7u8; 32];
//! let key = SigningKey::<MlDsa44>::from_seed(&seed.into());
//!
//! let token = Token::compact((), "payload");
//! let signed = token.sign::<_, SignatureBytes>(&key).unwrap();
//!
//! signed
//!     .unverify()
//!     .verify::<_, SignatureBytes>(&key.verifying_key())
//!     .unwrap();
//! ```
//!
//! [FIPS204]: https://csrc.nist.gov/pubs/fips/204/final
//! [RFC9964]: https://www.rfc-editor.org/rfc/rfc9964

use crate::key::FromFamilyKey;
use ::ml_dsa::{EncodedVerifyingKey, MlDsaParams, Seed, Signature};
use ::signature::{Keypair, MultipartSigner, MultipartVerifier, SignatureEncoding};
use base64ct::{Base64UrlUnpadded as Base64Url, Encoding};
use zeroize::Zeroizing;

pub use ::ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

use crate::key::{DeserializeJWK, JWKeyType, JsonWebKeyError, KeyType, Parameters, SerializeJWK};

use super::{AlgorithmIdentifier, JsonWebAlgorithm, SignatureBytes, TokenSigner, TokenVerifier};

macro_rules! ml_dsa_algorithm {
    ($alg:ident, $params:ident) => {
        impl JsonWebAlgorithm for ::ml_dsa::SigningKey<$params> {
            const IDENTIFIER: AlgorithmIdentifier = AlgorithmIdentifier::$alg;
        }

        impl JsonWebAlgorithm for ::ml_dsa::VerifyingKey<$params> {
            const IDENTIFIER: AlgorithmIdentifier = AlgorithmIdentifier::$alg;
        }

        impl FromFamilyKey<SigningKey> for ::ml_dsa::SigningKey<$params> {
            fn accepts(key: &SigningKey) -> bool {
                matches!(key, SigningKey::$params(_))
            }

            fn from_family_key(key: SigningKey) -> Option<Self> {
                match key {
                    SigningKey::$params(key) => Some(key),
                    _ => None,
                }
            }
        }

        impl FromFamilyKey<VerifyingKey> for ::ml_dsa::VerifyingKey<$params> {
            fn accepts(key: &VerifyingKey) -> bool {
                matches!(key, VerifyingKey::$params(_))
            }

            fn from_family_key(key: VerifyingKey) -> Option<Self> {
                match key {
                    VerifyingKey::$params(key) => Some(key),
                    _ => None,
                }
            }
        }
    };
}

ml_dsa_algorithm!(MlDsa44, MlDsa44);
ml_dsa_algorithm!(MlDsa65, MlDsa65);
ml_dsa_algorithm!(MlDsa87, MlDsa87);

impl<P> crate::key::SerializePublicJWK for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
    ::ml_dsa::VerifyingKey<P>: JsonWebAlgorithm,
{
    fn public_parameters(&self) -> Parameters {
        Keypair::verifying_key(self).parameters()
    }
}

impl<P> TokenSigner<Signature<P>> for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
    ::ml_dsa::VerifyingKey<P>: JsonWebAlgorithm,
{
    fn public_jwk(&self) -> Result<crate::key::JsonWebKey, crate::key::JsonWebKeyError> {
        crate::key::SerializePublicJWK::to_public_jwk(self)
    }
    fn try_sign_token(
        &self,
        header: &str,
        payload: &str,
    ) -> Result<Signature<P>, ::signature::Error> {
        self.try_multipart_sign(&[header.as_bytes(), b".", payload.as_bytes()])
    }
}

impl<P> TokenSigner<SignatureBytes> for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
    ::ml_dsa::VerifyingKey<P>: JsonWebAlgorithm,
{
    fn public_jwk(&self) -> Result<crate::key::JsonWebKey, crate::key::JsonWebKeyError> {
        crate::key::SerializePublicJWK::to_public_jwk(self)
    }
    fn try_sign_token(
        &self,
        header: &str,
        payload: &str,
    ) -> Result<SignatureBytes, ::signature::Error> {
        let signature = <Self as TokenSigner<Signature<P>>>::try_sign_token(self, header, payload)?;
        Ok(signature.to_bytes().as_slice().into())
    }
}

impl<P> TokenVerifier<Signature<P>> for ::ml_dsa::VerifyingKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
{
    fn verify_token(
        &self,
        header: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<Signature<P>, ::signature::Error> {
        let signature = Signature::<P>::try_from(signature)?;
        self.multipart_verify(&[header, b".", payload], &signature)?;
        Ok(signature)
    }
}

impl<P> TokenVerifier<SignatureBytes> for ::ml_dsa::VerifyingKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
{
    fn verify_token(
        &self,
        header: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<SignatureBytes, ::signature::Error> {
        <Self as TokenVerifier<Signature<P>>>::verify_token(self, header, payload, signature)?;
        Ok(signature.into())
    }
}

fn invalid_key(reason: impl Into<String>) -> JsonWebKeyError {
    JsonWebKeyError::InvalidKey("AKP", reason.into().into())
}

fn string_member<'p>(
    parameters: &'p Parameters,
    name: &'static str,
) -> Result<&'p str, JsonWebKeyError> {
    parameters
        .get(name)
        .ok_or(JsonWebKeyError::MissingParameter(name))?
        .as_str()
        .ok_or_else(|| invalid_key(format!("{name} must be a string")))
}

/// Check the `kty` (when present) and `alg` members of an AKP key.
fn check_members(
    parameters: &Parameters,
    algorithm: AlgorithmIdentifier,
) -> Result<(), JsonWebKeyError> {
    if let Some(kty) = parameters.get("kty")
        && kty.as_str() != Some(KeyType::AlgorithmKeyPair.as_str())
    {
        return Err(JsonWebKeyError::KeyType {
            expected: KeyType::AlgorithmKeyPair.to_string(),
            got: kty.to_string(),
        });
    }

    let alg = string_member(parameters, "alg")?;
    if alg != algorithm.to_string() {
        return Err(invalid_key(format!("got alg {alg}, expected {algorithm}")));
    }
    Ok(())
}

fn decode_member(
    parameters: &Parameters,
    name: &'static str,
) -> Result<Zeroizing<Vec<u8>>, JsonWebKeyError> {
    Base64Url::decode_vec(string_member(parameters, name)?)
        .map(Zeroizing::new)
        .map_err(|error| invalid_key(format!("invalid base64 encoding for {name}: {error}")))
}

impl<P> JWKeyType for ::ml_dsa::VerifyingKey<P>
where
    P: MlDsaParams,
{
    const KEY_TYPE: KeyType = KeyType::AlgorithmKeyPair;
}

impl<P> SerializeJWK for ::ml_dsa::VerifyingKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
{
    fn parameters(&self) -> Parameters {
        let mut parameters = Parameters::new();
        parameters.insert("alg", Self::IDENTIFIER);
        parameters.insert("pub", Base64Url::encode_string(&self.encode()));
        parameters
    }
}

impl<P> DeserializeJWK for ::ml_dsa::VerifyingKey<P>
where
    P: MlDsaParams,
    Self: JsonWebAlgorithm,
{
    fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
        check_members(&parameters, Self::IDENTIFIER)?;

        let bytes = decode_member(&parameters, "pub")?;
        let encoded = EncodedVerifyingKey::<P>::try_from(bytes.as_slice())
            .map_err(|_| invalid_key(format!("pub has the wrong length: {}", bytes.len())))?;

        Ok(Self::decode(&encoded))
    }
}

impl<P> JWKeyType for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
{
    const KEY_TYPE: KeyType = KeyType::AlgorithmKeyPair;
}

impl<P> SerializeJWK for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
    ::ml_dsa::VerifyingKey<P>: JsonWebAlgorithm,
{
    fn parameters(&self) -> Parameters {
        let mut parameters = self.verifying_key().parameters();
        parameters.insert("priv", Base64Url::encode_string(self.as_seed()));
        parameters
    }
}

impl<P> DeserializeJWK for ::ml_dsa::SigningKey<P>
where
    P: MlDsaParams,
    ::ml_dsa::VerifyingKey<P>: JsonWebAlgorithm,
{
    fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
        let public_key = ::ml_dsa::VerifyingKey::<P>::build(parameters.clone())?;

        let bytes = decode_member(&parameters, "priv")?;
        let seed = Zeroizing::new(
            Seed::try_from(bytes.as_slice())
                .map_err(|_| invalid_key(format!("priv must be 32 bytes, got {}", bytes.len())))?,
        );

        let key = Self::from_seed(&seed);
        if key.verifying_key() != public_key {
            return Err(invalid_key("pub does not match priv"));
        }
        Ok(key)
    }
}

macro_rules! ml_dsa_key_enum {
    ($(#[$meta:meta])* $name:ident, $key:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq)]
        #[non_exhaustive]
        pub enum $name {
            /// An ML-DSA-44 key.
            MlDsa44(::ml_dsa::$key<MlDsa44>),
            /// An ML-DSA-65 key.
            MlDsa65(::ml_dsa::$key<MlDsa65>),
            /// An ML-DSA-87 key.
            MlDsa87(::ml_dsa::$key<MlDsa87>),
        }

        impl Eq for $name {}

        impl From<::ml_dsa::$key<MlDsa44>> for $name {
            fn from(key: ::ml_dsa::$key<MlDsa44>) -> Self {
                Self::MlDsa44(key)
            }
        }

        impl From<::ml_dsa::$key<MlDsa65>> for $name {
            fn from(key: ::ml_dsa::$key<MlDsa65>) -> Self {
                Self::MlDsa65(key)
            }
        }

        impl From<::ml_dsa::$key<MlDsa87>> for $name {
            fn from(key: ::ml_dsa::$key<MlDsa87>) -> Self {
                Self::MlDsa87(key)
            }
        }

        impl JWKeyType for $name {
            const KEY_TYPE: KeyType = KeyType::AlgorithmKeyPair;
        }

        impl SerializeJWK for $name {
            fn parameters(&self) -> Parameters {
                match self {
                    Self::MlDsa44(key) => key.parameters(),
                    Self::MlDsa65(key) => key.parameters(),
                    Self::MlDsa87(key) => key.parameters(),
                }
            }
        }

        impl DeserializeJWK for $name {
            fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
                match string_member(&parameters, "alg")? {
                    "ML-DSA-44" => DeserializeJWK::build(parameters).map(Self::MlDsa44),
                    "ML-DSA-65" => DeserializeJWK::build(parameters).map(Self::MlDsa65),
                    "ML-DSA-87" => DeserializeJWK::build(parameters).map(Self::MlDsa87),
                    other => Err(invalid_key(format!("unsupported alg {other}"))),
                }
            }
        }
    };
}

ml_dsa_key_enum!(
    /// An ML-DSA signing key of any parameter set.
    SigningKey,
    SigningKey
);

ml_dsa_key_enum!(
    /// An ML-DSA verifying key of any parameter set.
    VerifyingKey,
    VerifyingKey
);

impl SigningKey {
    /// The verifying key which corresponds to this signing key.
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::MlDsa44(key) => VerifyingKey::MlDsa44(key.verifying_key()),
            Self::MlDsa65(key) => VerifyingKey::MlDsa65(key.verifying_key()),
            Self::MlDsa87(key) => VerifyingKey::MlDsa87(key.verifying_key()),
        }
    }
}

impl<P> From<::ml_dsa::SigningKey<P>> for crate::key::PrivateWebKey
where
    P: MlDsaParams,
    SigningKey: From<::ml_dsa::SigningKey<P>>,
{
    fn from(key: ::ml_dsa::SigningKey<P>) -> Self {
        Self::MlDsa(key.into())
    }
}

impl<P> From<::ml_dsa::VerifyingKey<P>> for crate::key::PublicWebKey
where
    P: MlDsaParams,
    VerifyingKey: From<::ml_dsa::VerifyingKey<P>>,
{
    fn from(key: ::ml_dsa::VerifyingKey<P>) -> Self {
        Self::MlDsa(key.into())
    }
}

#[cfg(test)]
mod test {
    use serde_json::{Value, json};

    use super::*;
    use crate::key::{JsonWebKey, Thumbprint};

    /// The examples from RFC 9964, appendix A.1.
    fn examples() -> [Value; 3] {
        [
            include_str!("../../tests/fixtures/rfc9964-ml-dsa-44.json"),
            include_str!("../../tests/fixtures/rfc9964-ml-dsa-65.json"),
            include_str!("../../tests/fixtures/rfc9964-ml-dsa-87.json"),
        ]
        .map(|source| serde_json::from_str(source).unwrap())
    }

    fn parts(jws: &str) -> (&str, &str, Vec<u8>) {
        let mut parts = jws.split('.');
        let header = parts.next().unwrap();
        let payload = parts.next().unwrap();
        let signature = Base64Url::decode_vec(parts.next().unwrap()).unwrap();
        (header, payload, signature)
    }

    #[test]
    fn rfc9964_signatures_verify() {
        for example in examples() {
            let key = VerifyingKey::from_value(example["jwk"].clone()).unwrap();
            let (header, payload, signature) = parts(example["jws"].as_str().unwrap());
            let (header, payload) = (header.as_bytes(), payload.as_bytes());

            let verify = |payload: &[u8], signature: &[u8]| match &key {
                VerifyingKey::MlDsa44(k) => {
                    TokenVerifier::<SignatureBytes>::verify_token(k, header, payload, signature)
                }
                VerifyingKey::MlDsa65(k) => {
                    TokenVerifier::<SignatureBytes>::verify_token(k, header, payload, signature)
                }
                VerifyingKey::MlDsa87(k) => {
                    TokenVerifier::<SignatureBytes>::verify_token(k, header, payload, signature)
                }
            };

            verify(payload, &signature).expect("RFC signature");
            assert!(verify(b"dGFtcGVyZWQ", &signature).is_err());
            assert!(verify(payload, &signature[1..]).is_err());
        }
    }

    #[test]
    fn rfc9964_keys_roundtrip_with_thumbprint() {
        for example in examples() {
            let jwk = &example["jwk"];
            let key = SigningKey::from_value(jwk.clone()).unwrap();

            let parameters = key.parameters();
            for member in ["alg", "pub", "priv"] {
                assert_eq!(parameters.get(member), Some(&jwk[member]), "{member}");
            }

            // The `kid` of each example is its thumbprint.
            let serialized: JsonWebKey = key.verifying_key().to_jwk().unwrap();
            assert_eq!(
                serde_json::to_value(Thumbprint::<sha2::Sha256>::from_jwk(&serialized).unwrap())
                    .unwrap(),
                jwk["kid"]
            );
        }
    }

    #[test]
    fn rejects_invalid_keys() {
        let [example, other, _] = examples();
        let jwk = &example["jwk"];

        let with = |member: &str, value: Value| {
            let mut jwk = jwk.clone();
            jwk[member] = value;
            SigningKey::from_value(jwk)
        };

        assert!(with("alg", json!("ML-DSA-65")).is_err(), "wrong pub size");
        assert!(with("alg", json!("ES256")).is_err());
        assert!(with("alg", Value::Null).is_err());
        assert!(with("kty", json!("EC")).is_err());
        assert!(with("pub", json!("AAAA")).is_err());
        assert!(with("priv", json!("AAAA")).is_err());
        assert!(with("priv", other["jwk"]["pub"].clone()).is_err());

        // A seed which is well formed, but belongs to a different public key.
        let seed = Base64Url::encode_string(&[1u8; 32]);
        assert!(with("priv", json!(seed)).is_err(), "mismatched pub");

        for member in ["alg", "pub", "priv"] {
            let mut jwk = jwk.clone();
            jwk.as_object_mut().unwrap().remove(member);
            assert!(SigningKey::from_value(jwk).is_err(), "missing {member}");
        }
    }

    #[test]
    fn debug_does_not_print_the_seed() {
        let [example, ..] = examples();
        let jwk: JsonWebKey = serde_json::from_value(example["jwk"].clone()).unwrap();
        let rendered = format!("{jwk:?}");

        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(example["jwk"]["priv"].as_str().unwrap()));
    }
}
