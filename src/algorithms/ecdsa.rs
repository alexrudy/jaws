//! Elliptic Curve Digital Signature Algorithm (ECDSA) signing algorithms
//!
//! This module provides implementations of the ECDSA signing algorithms for use with JSON Web Tokens.
//!
//! Although the ECDSA algorithm is defined in [RFC7518](https://tools.ietf.org/html/rfc7518), it is defined
//! against the non-deterministic version, which has been shown to have problems with key recovery, and so uses
//! the deterministic version defined in [RFC6979](https://tools.ietf.org/html/rfc6979).
//!
//! This could be changed to use the non-deterministic version specified in [RFC6979](https://tools.ietf.org/html/rfc6979)
//! by requiring an random number generator as an additional parameter to the signing algorithm, but this is not
//! currently easily supported.
//!
//! It uses [ecdsa::SigningKey] and [ecdsa::VerifyingKey] as the key types, and provides implementations of the ECDSA
//! signing algorithms for the following curves:
//! - P-256 (ES256)
//! - P-384 (ES384)
//!
//! # Supported Algorithms
//!
//! - ES256: ECDSA using P-256 and SHA-256
//! - ES384: ECDSA using P-384 and SHA-384
#![cfg_attr(
    all(feature = "p256", feature = "fmt", feature = "claims"),
    doc = r#"
# Examples:

Signing with an ECDSA key:

```rust
use serde_json::json;

use ecdsa::SigningKey;
use ecdsa::Signature;
use elliptic_curve::FieldBytes;
use base64ct::{Encoding, Base64UrlUnpadded};

use jaws::{Claims, RegisteredClaims, Token};
use jaws::JWTFormat;

// Create a new ECDSA signing key for the P-256 curve
// This is the key used in Appendix A.3 of RFC 7518

let mut key_bytes = FieldBytes::<p256::NistP256>::default();
base64ct::Base64UrlUnpadded::decode("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI", &mut key_bytes).unwrap();
let key: SigningKey<p256::NistP256> = SigningKey::from_slice(&key_bytes).unwrap();

// Claims can combine registered and custom fields. The claims object
// can be any type which implements [serde::Serialize]
let claims: Claims<serde_json::Value, (), String, (), ()> = Claims {
    registered: RegisteredClaims {
        subject: "1234567890".to_string().into(),
        ..Default::default()
    },
    claims: json!({
        "name": "John Doe",
        "admin": true,
    }),
};

// Create a token with the default headers, and no custom headers.
// The unit type can be used here because it implements [serde::Serialize],
// but a custom type could be passed if we wanted to have custom header
// fields.
let mut token = Token::compact((), claims);
*token.header_mut().r#type() = Some("JWT".to_string());

// Sign the token with the ECDSA key, and print the result.
let signed = token.sign::<_, Signature<_>>(&key).unwrap();
// Print out the compact form you would use as a token
println!("{}", signed.rendered().unwrap());

// Print out the formatted form useful for debugging
println!("{}", signed.formatted());
```
"#
)]

use base64ct::Base64UrlUnpadded as Base64Url;
use base64ct::Encoding;
use bytes::Bytes;
#[cfg(feature = "rand")]
use digest::Digest;
use digest::array::Array;
#[cfg(feature = "rand")]
use ecdsa::DigestAlgorithm;
use ecdsa::EcdsaCurve;
use ecdsa::Sec1Point;
use elliptic_curve::CurveArithmetic;
use elliptic_curve::sec1::FromSec1Point;
use elliptic_curve::sec1::ToSec1Point;
use elliptic_curve::{
    AffinePoint, Curve, FieldBytes, FieldBytesSize, PublicKey, Scalar, SecretKey,
    ops::Invert,
    sec1::{Coordinates, ModulusSize, ValidatePublicKey},
    subtle::CtOption,
};

use pkcs8::AssociatedOid;
use signature::Keypair;
#[cfg(feature = "rand")]
use signature::RandomizedDigestSigner;

#[cfg(feature = "p256")]
pub use p256::NistP256;

#[cfg(feature = "p384")]
pub use p384::NistP384;

#[cfg(feature = "p521")]
pub use p521::NistP521;
use signature::SignatureEncoding;

use crate::key::DeserializeJWK;
use crate::key::FromFamilyKey;
use crate::key::JWKeyType;
use crate::key::JsonWebKeyError;
use crate::key::KeyType;
use crate::key::Parameters;
use crate::key::SerializeJWK;

use super::AlgorithmIdentifier;
use super::DynJsonWebAlgorithm;
use super::SignatureBytes;

/// Trait to provide the extra parameters required
/// for JWK serialization of ecdsa-compatible curves.
pub trait JwkCurve {
    /// The `crv` parameter for this curve type.
    const CRV: &'static str;
}

impl<C> From<::ecdsa::Signature<C>> for super::SignatureBytes
where
    C: EcdsaCurve,
    ::ecdsa::Signature<C>: SignatureEncoding,
{
    fn from(sig: ::ecdsa::Signature<C>) -> Self {
        Self::from(Bytes::copy_from_slice(sig.to_bytes().as_ref()))
    }
}

impl<C> crate::key::JWKeyType for PublicKey<C>
where
    C: CurveArithmetic,
{
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl<C> crate::key::SerializeJWK for PublicKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn parameters(&self) -> Parameters {
        let mut params = Parameters::new();

        params.insert("crv", C::CRV);
        let point = self.to_sec1_point(false);
        let Coordinates::Uncompressed { x, y } = point.coordinates() else {
            panic!("can't extract jwk coordinates from compressed or compact field points")
        };

        params.insert("x", Base64Url::encode_string(x));
        params.insert("y", Base64Url::encode_string(y));
        params
    }
}

impl<C> crate::key::DeserializeJWK for PublicKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn build(parameters: Parameters) -> Result<Self, crate::key::JsonWebKeyError> {
        let crv = parameters
            .get("crv")
            .and_then(|c| c.as_str())
            .ok_or(crate::key::JsonWebKeyError::MissingParameter("crv"))?;

        if crv != C::CRV {
            return Err(crate::key::JsonWebKeyError::InvalidKey(
                "EC",
                format!("got crv {}, expected {}", crv, C::CRV).into(),
            ));
        }

        fn get<C>(
            parameters: &Parameters,
            name: &'static str,
        ) -> Result<Array<u8, <C as Curve>::FieldBytesSize>, crate::key::JsonWebKeyError>
        where
            C: Curve,
        {
            parameters
                .get(name)
                .and_then(|c| c.as_str())
                .ok_or(crate::key::JsonWebKeyError::MissingParameter(name))
                .and_then(|c| {
                    let mut bytes: Array<u8, <C as Curve>::FieldBytesSize> = Default::default();
                    Base64Url::decode(c, bytes.as_mut()).map_err(|error| {
                        crate::key::JsonWebKeyError::InvalidKey(
                            "EC",
                            format!("invalid base64 encoding for {}: {}", name, error).into(),
                        )
                    })?;
                    Ok(bytes)
                })
        }

        let x = get::<C>(&parameters, "x")?;
        let y = get::<C>(&parameters, "y")?;

        let point: Sec1Point<C> = Sec1Point::<C>::from_affine_coordinates(&x, &y, false);

        Option::from(Self::from_sec1_point(&point)).ok_or_else(|| {
            crate::key::JsonWebKeyError::InvalidKey(
                "EC",
                String::from("An error occured encoding the EC point").into(),
            )
        })
    }
}

impl<C> crate::key::JWKeyType for ::ecdsa::VerifyingKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl<C> crate::key::SerializeJWK for ::ecdsa::VerifyingKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn parameters(&self) -> Parameters {
        PublicKey::from(self).parameters()
    }
}

impl<C> crate::key::DeserializeJWK for ::ecdsa::VerifyingKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn build(parameters: Parameters) -> Result<Self, crate::key::JsonWebKeyError> {
        PublicKey::build(parameters).map(Self::from)
    }
}

impl<C> crate::key::SerializeJWK for SecretKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic + AssociatedOid,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn parameters(&self) -> Parameters {
        let mut parameters = self.public_key().parameters();
        let d = self.as_scalar_value();
        parameters.insert("d", Base64Url::encode_string(&d.to_bytes()));

        parameters
    }
}

impl<C> crate::key::JWKeyType for SecretKey<C>
where
    C: Curve,
{
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl<C> crate::key::DeserializeJWK for SecretKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic + ValidatePublicKey,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn build(parameters: Parameters) -> Result<Self, crate::key::JsonWebKeyError> {
        let d = parameters
            .get("d")
            .and_then(|c| c.as_str())
            .ok_or(crate::key::JsonWebKeyError::MissingParameter("d"))?;
        let mut d_bytes = FieldBytes::<C>::default();
        base64ct::Base64UrlUnpadded::decode(d, &mut d_bytes).map_err(|error| {
            crate::key::JsonWebKeyError::InvalidKey(
                "EC",
                format!("invalid base64 encoding for d: {}", error).into(),
            )
        })?;
        let secret_key = SecretKey::from_bytes(&d_bytes).map_err(|error| {
            crate::key::JsonWebKeyError::InvalidKey(
                "EC",
                format!("invalid secret key: {}", error).into(),
            )
        })?;

        let public_key: PublicKey<C> = PublicKey::build(parameters)?;
        C::validate_public_key(&secret_key, &public_key.to_sec1_point(false)).map_err(
            |error: elliptic_curve::Error| JsonWebKeyError::InvalidKey("EC", error.into()),
        )?;

        Ok(secret_key)
    }
}

impl<C> crate::key::JWKeyType for ecdsa::SigningKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
{
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl<C> crate::key::SerializeJWK for ecdsa::SigningKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic + AssociatedOid,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn parameters(&self) -> Parameters {
        SecretKey::from(self).parameters()
    }
}

impl<C> crate::key::SerializePublicJWK for ecdsa::SigningKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn public_parameters(&self) -> Parameters {
        Keypair::verifying_key(self).parameters()
    }
}

impl<C> crate::key::DeserializeJWK for ecdsa::SigningKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic + AssociatedOid,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn build(parameters: Parameters) -> Result<Self, crate::key::JsonWebKeyError> {
        SecretKey::build(parameters).map(Self::from)
    }
}

macro_rules! jose_ecdsa_algorithm {
    ($alg:ident, $curve:ty, $name:literal, $variant:ident) => {
        $crate::algorithms::jose_algorithm!(
            $alg,
            ecdsa::SigningKey<$curve>,
            ecdsa::VerifyingKey<$curve>,
            <$curve as ::ecdsa::DigestAlgorithm>::Digest,
            ::ecdsa::Signature<$curve>
        );

        impl FromFamilyKey<SigningKey> for ::ecdsa::SigningKey<$curve> {
            fn accepts(key: &SigningKey) -> bool {
                matches!(key, SigningKey::$variant(_))
            }

            fn from_family_key(key: SigningKey) -> Option<Self> {
                match key {
                    SigningKey::$variant(key) => Some(key),
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }
        }

        impl FromFamilyKey<VerifyingKey> for ::ecdsa::VerifyingKey<$curve> {
            fn accepts(key: &VerifyingKey) -> bool {
                matches!(key, VerifyingKey::$variant(_))
            }

            fn from_family_key(key: VerifyingKey) -> Option<Self> {
                match key {
                    VerifyingKey::$variant(key) => Some(key),
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }
        }

        impl JwkCurve for $curve {
            const CRV: &'static str = $name;
        }
    };
}

#[cfg(feature = "rand")]
impl<S, C> crate::algorithms::RandomizedTokenSigner<S> for ecdsa::SigningKey<C>
where
    C: JwkCurve + EcdsaCurve + CurveArithmetic + DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
    S: SignatureEncoding,
    Self: RandomizedDigestSigner<C::Digest, S> + crate::algorithms::DynJsonWebAlgorithm,
{
    fn public_jwk(&self) -> Result<crate::key::JsonWebKey, crate::key::JsonWebKeyError> {
        crate::key::SerializePublicJWK::to_public_jwk(self)
    }

    fn try_sign_token(
        &self,
        header: &str,
        payload: &str,
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<S, signature::Error> {
        self.try_sign_digest_with_rng(rng, |digest| {
            digest.update(header.as_bytes());
            digest.update(b".");
            digest.update(payload.as_bytes());
            Ok(())
        })
    }
}

impl<C> From<::ecdsa::SigningKey<C>> for crate::key::PrivateWebKey
where
    C: EcdsaCurve + CurveArithmetic,
    SigningKey: From<::ecdsa::SigningKey<C>>,
{
    fn from(key: ::ecdsa::SigningKey<C>) -> Self {
        Self::EcDsa(key.into())
    }
}

impl<C> From<::ecdsa::VerifyingKey<C>> for crate::key::PublicWebKey
where
    C: EcdsaCurve + CurveArithmetic,
    VerifyingKey: From<::ecdsa::VerifyingKey<C>>,
{
    fn from(key: ::ecdsa::VerifyingKey<C>) -> Self {
        Self::EcDsa(key.into())
    }
}

#[cfg(feature = "p256")]
jose_ecdsa_algorithm!(ES256, NistP256, "P-256", P256);

#[cfg(feature = "p384")]
jose_ecdsa_algorithm!(ES384, NistP384, "P-384", P384);

#[cfg(feature = "p521")]
jose_ecdsa_algorithm!(ES512, NistP521, "P-521", P521);

/// Represents an ECDSA signing key for use with JWE.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningKey {
    /// A signing key for use with JWE and the NIST P-256 curve.
    #[cfg(feature = "p256")]
    P256(ecdsa::SigningKey<NistP256>),
    /// A signing key for use with JWE and the NIST P-384 curve.
    #[cfg(feature = "p384")]
    P384(ecdsa::SigningKey<NistP384>),
    /// A signing key for use with JWE and the NIST P-521 curve.
    #[cfg(feature = "p521")]
    P521(ecdsa::SigningKey<NistP521>),
}

#[cfg(feature = "p256")]
impl From<ecdsa::SigningKey<NistP256>> for SigningKey {
    fn from(value: ecdsa::SigningKey<NistP256>) -> Self {
        SigningKey::P256(value)
    }
}

#[cfg(feature = "p384")]
impl From<ecdsa::SigningKey<NistP384>> for SigningKey {
    fn from(value: ecdsa::SigningKey<NistP384>) -> Self {
        SigningKey::P384(value)
    }
}

#[cfg(feature = "p521")]
impl From<ecdsa::SigningKey<NistP521>> for SigningKey {
    fn from(value: ecdsa::SigningKey<NistP521>) -> Self {
        SigningKey::P521(value)
    }
}

impl crate::key::SerializePublicJWK for SigningKey {
    fn public_parameters(&self) -> Parameters {
        Keypair::verifying_key(self).parameters()
    }
}

impl Keypair for SigningKey {
    type VerifyingKey = VerifyingKey;

    fn verifying_key(&self) -> Self::VerifyingKey {
        match self {
            #[cfg(feature = "p256")]
            SigningKey::P256(signing_key) => VerifyingKey::P256(*signing_key.verifying_key()),
            #[cfg(feature = "p384")]
            SigningKey::P384(signing_key) => VerifyingKey::P384(*signing_key.verifying_key()),
            #[cfg(feature = "p521")]
            SigningKey::P521(signing_key) => VerifyingKey::P521(*signing_key.verifying_key()),
        }
    }
}

impl DynJsonWebAlgorithm for SigningKey {
    fn identifier(&self) -> AlgorithmIdentifier {
        match self {
            #[cfg(feature = "p256")]
            SigningKey::P256(_) => AlgorithmIdentifier::ES256,
            #[cfg(feature = "p384")]
            SigningKey::P384(_) => AlgorithmIdentifier::ES384,
            #[cfg(feature = "p521")]
            SigningKey::P521(_) => AlgorithmIdentifier::ES512,
        }
    }
}

impl JWKeyType for SigningKey {
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl SerializeJWK for SigningKey {
    fn parameters(&self) -> Parameters {
        match self {
            #[cfg(feature = "p256")]
            SigningKey::P256(signing_key) => signing_key.parameters(),
            #[cfg(feature = "p384")]
            SigningKey::P384(signing_key) => signing_key.parameters(),
            #[cfg(feature = "p521")]
            SigningKey::P521(signing_key) => signing_key.parameters(),
        }
    }
}

impl DeserializeJWK for SigningKey {
    fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
        let curve = parameters
            .get("crv")
            .and_then(|v| v.as_str())
            .ok_or(JsonWebKeyError::MissingParameter("crv"))?;
        match curve {
            #[cfg(feature = "p256")]
            "P-256" => Ok(SigningKey::P256(ecdsa::SigningKey::<NistP256>::build(
                parameters,
            )?)),
            #[cfg(feature = "p384")]
            "P-384" => Ok(SigningKey::P384(ecdsa::SigningKey::<NistP384>::build(
                parameters,
            )?)),
            #[cfg(feature = "p521")]
            "P-521" => Ok(SigningKey::P521(ecdsa::SigningKey::<NistP521>::build(
                parameters,
            )?)),
            _ => Err(JsonWebKeyError::InvalidKey(
                "EC",
                "unsupported curve".into(),
            )),
        }
    }
}

impl crate::algorithms::TokenSigner for SigningKey {
    fn public_jwk(&self) -> Result<crate::key::JsonWebKey, crate::key::JsonWebKeyError> {
        crate::key::SerializePublicJWK::to_public_jwk(self)
    }

    fn try_sign_token(
        &self,
        header: &str,
        payload: &str,
    ) -> Result<SignatureBytes, signature::Error> {
        match self {
            #[cfg(feature = "p256")]
            SigningKey::P256(key) => key.try_sign_token(header, payload),
            #[cfg(feature = "p384")]
            SigningKey::P384(key) => key.try_sign_token(header, payload),
            #[cfg(feature = "p521")]
            SigningKey::P521(key) => key.try_sign_token(header, payload),
        }
    }
}

/// Represents an ECDSA verifying key for use with JWE.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyingKey {
    /// A verifying key for use with JWE and the NIST P-256 curve.
    #[cfg(feature = "p256")]
    P256(ecdsa::VerifyingKey<NistP256>),

    /// A verifying key for use with JWE and the NIST P-384 curve.
    #[cfg(feature = "p384")]
    P384(ecdsa::VerifyingKey<NistP384>),

    /// A verifying key for use with JWE and the NIST P-521 curve.
    #[cfg(feature = "p521")]
    P521(ecdsa::VerifyingKey<NistP521>),
}

#[cfg(feature = "p256")]
impl From<ecdsa::VerifyingKey<NistP256>> for VerifyingKey {
    fn from(value: ecdsa::VerifyingKey<NistP256>) -> Self {
        VerifyingKey::P256(value)
    }
}

#[cfg(feature = "p384")]
impl From<ecdsa::VerifyingKey<NistP384>> for VerifyingKey {
    fn from(value: ecdsa::VerifyingKey<NistP384>) -> Self {
        VerifyingKey::P384(value)
    }
}

#[cfg(feature = "p521")]
impl From<ecdsa::VerifyingKey<NistP521>> for VerifyingKey {
    fn from(value: ecdsa::VerifyingKey<NistP521>) -> Self {
        VerifyingKey::P521(value)
    }
}

impl DynJsonWebAlgorithm for VerifyingKey {
    fn identifier(&self) -> AlgorithmIdentifier {
        match self {
            #[cfg(feature = "p256")]
            VerifyingKey::P256(_) => AlgorithmIdentifier::ES256,
            #[cfg(feature = "p384")]
            VerifyingKey::P384(_) => AlgorithmIdentifier::ES384,
            #[cfg(feature = "p521")]
            VerifyingKey::P521(_) => AlgorithmIdentifier::ES512,
        }
    }
}

impl JWKeyType for VerifyingKey {
    const KEY_TYPE: KeyType = KeyType::EllipticCurve;
}

impl SerializeJWK for VerifyingKey {
    fn parameters(&self) -> Parameters {
        match self {
            #[cfg(feature = "p256")]
            VerifyingKey::P256(verifying_key) => verifying_key.parameters(),
            #[cfg(feature = "p384")]
            VerifyingKey::P384(verifying_key) => verifying_key.parameters(),
            #[cfg(feature = "p521")]
            VerifyingKey::P521(verifying_key) => verifying_key.parameters(),
        }
    }
}

impl DeserializeJWK for VerifyingKey {
    fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
        let curve = parameters
            .get("crv")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonWebKeyError::MissingParameter("crv"))?;
        match curve {
            #[cfg(feature = "p256")]
            "P-256" => Ok(VerifyingKey::P256(ecdsa::VerifyingKey::<NistP256>::build(
                parameters,
            )?)),
            #[cfg(feature = "p384")]
            "P-384" => Ok(VerifyingKey::P384(ecdsa::VerifyingKey::<NistP384>::build(
                parameters,
            )?)),
            #[cfg(feature = "p521")]
            "P-521" => Ok(VerifyingKey::P521(ecdsa::VerifyingKey::<NistP521>::build(
                parameters,
            )?)),
            _ => Err(JsonWebKeyError::InvalidKey(
                "EC",
                "unsupported curve".into(),
            )),
        }
    }
}

#[cfg(all(test, feature = "p256"))]
mod test {

    use super::*;
    use crate::{
        SignatureBytes,
        algorithms::{TokenSigner, TokenVerifier},
        key::SerializeJWK,
    };

    use static_assertions as sa;

    sa::assert_impl_all!(::ecdsa::SigningKey<NistP256>: TokenSigner<ecdsa::Signature<NistP256>>, SerializeJWK);
    sa::assert_impl_all!(::ecdsa::VerifyingKey<NistP256>: TokenVerifier<ecdsa::Signature<NistP256>>, SerializeJWK);

    fn strip_whitespace(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }

    #[test]
    fn rfc7515_example_a3_signature() {
        let pkey = crate::key::fixtures::rfc7515_a3();

        let key = ::ecdsa::SigningKey::from_value(pkey).unwrap();
        let ec_jwk = key.to_jwk().unwrap();
        assert_eq!(key, ::ecdsa::SigningKey::from_jwk(&ec_jwk).unwrap());

        let payload = strip_whitespace(
            "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt
            cGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
        );

        let header = strip_whitespace("eyJhbGciOiJFUzI1NiJ9");

        let signature: ::ecdsa::Signature<NistP256> = key.sign_token(&header, &payload);
        eprintln!("sig: {:?}", signature.to_bytes().as_slice());

        let verify = *key.verifying_key();
        // assert_eq!(ecpkey.to_public_key().unwrap(), (&verify).into());

        TokenVerifier::<ecdsa::Signature<NistP256>>::verify_token(
            &verify,
            header.as_bytes(),
            payload.as_bytes(),
            signature.to_bytes().as_slice(),
        )
        .expect("signature verification for internal example failed");

        let signature = SignatureBytes::from_b64url(&strip_whitespace(
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
        )).unwrap();

        TokenVerifier::<SignatureBytes>::verify_token(
            &verify,
            header.as_bytes(),
            payload.as_bytes(),
            signature.to_bytes().as_ref(),
        )
        .expect("signature verification for RFC7515a3 example failed");
    }

    macro_rules! ecdsa_algorithm_test {
        ($name:ident, $curve:ty) => {
            #[cfg(feature = "rand")]
            #[test]
            fn $name() {
                use ecdsa::elliptic_curve::common::Generate;
                use serde_json::json;
                let key =
                    ::ecdsa::SigningKey::<$curve>::try_generate_from_rng(&mut rand::rngs::SysRng)
                        .unwrap();
                let verify = *key.verifying_key();

                let payload = json! {
                    {
                        "iss": "joe",
                        "exp": 1300819380,
                        "http://example.com/is_root": true
                    }
                };

                let token = crate::Token::compact((), payload);

                let signed = token
                    .clone()
                    .sign::<_, ecdsa::Signature<$curve>>(&key)
                    .unwrap();
                let unverified = signed.unverify();
                unverified
                    .verify::<_, ecdsa::Signature<$curve>>(&verify)
                    .unwrap();

                let signed = token.clone().sign::<_, SignatureBytes>(&key).unwrap();
                let unverified = signed.unverify();
                unverified.verify::<_, SignatureBytes>(&verify).unwrap();

                let key_r = key.to_jwk().unwrap();
                let key_b = ::ecdsa::SigningKey::<$curve>::from_jwk(&key_r).unwrap();
                assert_eq!(key_b, key);
            }
        };
    }

    #[cfg(feature = "p256")]
    ecdsa_algorithm_test!(p256_roundtrip, NistP256);

    #[cfg(feature = "p384")]
    ecdsa_algorithm_test!(p384_roundtrip, NistP384);

    #[cfg(feature = "p521")]
    ecdsa_algorithm_test!(p521_roundtrip, NistP521);
}

#[cfg(all(test, feature = "ecdsa"))]
mod jwk_tests {
    use super::*;
    use crate::key::fixtures;
    use serde_json::json;

    /// The number of bytes in the base64url-decoded value of a JWK member.
    fn decoded_len(value: Option<&serde_json::Value>) -> usize {
        Base64Url::decode_vec(value.unwrap().as_str().unwrap())
            .unwrap()
            .len()
    }

    /// Tests which run for each curve.
    macro_rules! curve_tests {
        ($module:ident, $feature:literal, $curve:ty, $crv:literal, $alg:ident, $variant:ident, $size:literal, $fixture:ident) => {
            #[cfg(feature = $feature)]
            mod $module {
                use super::*;

                fn key() -> ::ecdsa::SigningKey<$curve> {
                    fixtures::$fixture()
                }

                #[test]
                fn signing_key_jwk_roundtrip() {
                    let key = key();
                    let jwk = key.to_jwk().unwrap();

                    assert_eq!(jwk.key_type(), "EC");
                    assert_eq!(jwk.parameters().get("crv"), Some(&json!($crv)));

                    let back = ::ecdsa::SigningKey::<$curve>::from_jwk(&jwk).unwrap();
                    assert_eq!(back, key);
                }

                #[test]
                fn jwk_members_are_full_length() {
                    // RFC 7518 section 6.2: coordinates and the private scalar are
                    // fixed-length octet strings, even with leading zeros. Use plenty
                    // of keys to make a stripped leading zero likely to show up.
                    for _ in 0..64 {
                        let jwk = key().to_jwk().unwrap();
                        for member in ["x", "y", "d"] {
                            assert_eq!(
                                decoded_len(jwk.parameters().get(member)),
                                $size,
                                "{member} is the wrong length"
                            );
                        }
                    }
                }

                #[test]
                fn verifying_key_jwk_roundtrip() {
                    let key = key();
                    let verifying = *key.verifying_key();

                    let jwk = verifying.to_jwk().unwrap();
                    assert_eq!(jwk.key_type(), "EC");
                    assert!(jwk.parameters().get("d").is_none());
                    assert_eq!(jwk.parameters().len(), 3, "crv, x and y");

                    let back = ::ecdsa::VerifyingKey::<$curve>::from_jwk(&jwk).unwrap();
                    assert_eq!(back, verifying);

                    // The public members match those of the signing key.
                    let private = key.to_jwk().unwrap();
                    for member in ["crv", "x", "y"] {
                        assert_eq!(
                            jwk.parameters().get(member),
                            private.parameters().get(member)
                        );
                    }
                }

                #[test]
                fn elliptic_curve_keys_jwk_roundtrip() {
                    let key = key();

                    let secret = ::elliptic_curve::SecretKey::<$curve>::from(&key);
                    let back =
                        ::elliptic_curve::SecretKey::<$curve>::from_jwk(&secret.to_jwk().unwrap())
                            .unwrap();
                    assert_eq!(back.parameters(), secret.parameters());
                    assert_eq!(secret.parameters(), key.parameters());

                    let public = ::elliptic_curve::PublicKey::<$curve>::from(key.verifying_key());
                    let back =
                        ::elliptic_curve::PublicKey::<$curve>::from_jwk(&public.to_jwk().unwrap())
                            .unwrap();
                    assert_eq!(back, public);
                    assert_eq!(public.parameters(), key.verifying_key().parameters());
                }

                #[test]
                fn enum_signing_key_jwk_roundtrip() {
                    let key = key();
                    let signing = SigningKey::from(key.clone());

                    assert_eq!(signing.identifier(), AlgorithmIdentifier::$alg);
                    assert_eq!(signing.parameters(), key.parameters());

                    let back = SigningKey::from_jwk(&signing.to_jwk().unwrap()).unwrap();
                    assert!(matches!(back, SigningKey::$variant(_)));
                    assert_eq!(back, signing);
                }

                #[test]
                fn enum_verifying_key_jwk_roundtrip() {
                    let key = key();
                    let verifying = SigningKey::from(key.clone()).verifying_key();

                    assert_eq!(verifying.identifier(), AlgorithmIdentifier::$alg);
                    assert_eq!(verifying, VerifyingKey::from(*key.verifying_key()));
                    assert_eq!(verifying.parameters(), key.verifying_key().parameters());

                    let back = VerifyingKey::from_jwk(&verifying.to_jwk().unwrap()).unwrap();
                    assert!(matches!(back, VerifyingKey::$variant(_)));
                    assert_eq!(back, verifying);
                }

                #[test]
                fn enum_keys_reject_other_curves() {
                    let jwk = key().to_jwk().unwrap();

                    for other in ["P-256", "P-384", "P-521"] {
                        if other == $crv {
                            continue;
                        }

                        let mut parameters = jwk.parameters().clone();
                        parameters.insert("kty", "EC");
                        parameters.insert("crv", other);
                        assert!(
                            SigningKey::build(parameters.clone()).is_err(),
                            "{} key accepted as {other}",
                            $crv
                        );

                        parameters.remove("d");
                        assert!(
                            VerifyingKey::build(parameters).is_err(),
                            "{} key accepted as {other}",
                            $crv
                        );
                    }
                }
            }
        };
    }

    curve_tests!(
        curve_p256, "p256", NistP256, "P-256", ES256, P256, 32, ec_p256
    );
    curve_tests!(
        curve_p384, "p384", NistP384, "P-384", ES384, P384, 48, ec_p384
    );
    curve_tests!(
        curve_p521, "p521", NistP521, "P-521", ES512, P521, 66, ec_p521
    );

    /// Tests which use the key from RFC 7515, appendix A.3.
    #[cfg(feature = "p256")]
    mod rfc7515_a3 {
        use super::*;
        use crate::key::JsonWebKeyError;

        fn jwk() -> serde_json::Value {
            fixtures::rfc7515_a3()
        }

        fn without(member: &str) -> serde_json::Value {
            let mut value = jwk();
            value.as_object_mut().unwrap().remove(member);
            value
        }

        fn with(member: &str, replacement: serde_json::Value) -> serde_json::Value {
            let mut value = jwk();
            value[member] = replacement;
            value
        }

        #[test]
        fn private_key_serializes_unchanged() {
            let key = ::ecdsa::SigningKey::<NistP256>::from_value(jwk()).unwrap();
            let serialized = key.to_jwk().unwrap();

            let mut expected = jwk();
            expected.as_object_mut().unwrap().remove("kty");
            assert_eq!(
                serde_json::to_value(serialized.parameters()).unwrap(),
                expected
            );
        }

        #[test]
        fn public_key_serializes_unchanged() {
            let key = ::ecdsa::VerifyingKey::<NistP256>::from_value(jwk()).unwrap();
            let serialized = key.to_jwk().unwrap();

            let mut expected = jwk();
            let object = expected.as_object_mut().unwrap();
            object.remove("kty");
            object.remove("d");
            assert_eq!(
                serde_json::to_value(serialized.parameters()).unwrap(),
                expected
            );
        }

        #[test]
        fn enum_keys_deserialize() {
            let signing = SigningKey::from_value(jwk()).unwrap();
            assert!(matches!(signing, SigningKey::P256(_)));

            let verifying = VerifyingKey::from_value(jwk()).unwrap();
            assert!(matches!(verifying, VerifyingKey::P256(_)));

            assert_eq!(signing.verifying_key(), verifying);
        }

        #[test]
        fn missing_members_are_rejected() {
            for member in ["crv", "x", "y"] {
                assert!(
                    ::ecdsa::VerifyingKey::<NistP256>::from_value(without(member)).is_err(),
                    "verifying key without {member}"
                );
                assert!(
                    VerifyingKey::from_value(without(member)).is_err(),
                    "verifying key enum without {member}"
                );
            }

            for member in ["crv", "x", "y", "d"] {
                assert!(
                    ::ecdsa::SigningKey::<NistP256>::from_value(without(member)).is_err(),
                    "signing key without {member}"
                );
                assert!(
                    SigningKey::from_value(without(member)).is_err(),
                    "signing key enum without {member}"
                );
            }
        }

        #[test]
        fn enum_keys_report_missing_crv() {
            assert!(matches!(
                SigningKey::from_value(without("crv")),
                Err(JsonWebKeyError::MissingParameter("crv"))
            ));
            assert!(matches!(
                VerifyingKey::from_value(without("crv")),
                Err(JsonWebKeyError::MissingParameter("crv"))
            ));
        }

        #[test]
        fn unknown_curves_are_rejected() {
            for crv in ["secp256k1", "P-192", "p-256", ""] {
                assert!(
                    SigningKey::from_value(with("crv", json!(crv))).is_err(),
                    "signing key accepted crv {crv:?}"
                );
                assert!(
                    VerifyingKey::from_value(with("crv", json!(crv))).is_err(),
                    "verifying key accepted crv {crv:?}"
                );
            }
        }

        #[test]
        fn malformed_members_are_rejected() {
            for member in ["x", "y", "d"] {
                for bad in [json!(1), json!(null), json!("!!!"), json!(""), json!("AQ")] {
                    assert!(
                        ::ecdsa::SigningKey::<NistP256>::from_value(with(member, bad.clone()))
                            .is_err(),
                        "signing key accepted {member}={bad}"
                    );
                }
            }
        }

        #[test]
        fn point_off_the_curve_is_rejected() {
            // Swap the coordinates: still valid base64url of the right length, but
            // no longer on the curve.
            let mut swapped = jwk();
            swapped["x"] = jwk()["y"].clone();
            swapped["y"] = jwk()["x"].clone();

            assert!(::ecdsa::VerifyingKey::<NistP256>::from_value(swapped.clone()).is_err());
            assert!(VerifyingKey::from_value(swapped).is_err());
        }

        #[test]
        fn zero_private_scalar_is_rejected() {
            let zero = Base64Url::encode_string(&[0u8; 32]);
            assert!(::ecdsa::SigningKey::<NistP256>::from_value(with("d", json!(zero))).is_err());
        }

        #[test]
        fn other_key_types_are_rejected() {
            for kty in ["RSA", "oct", "OKP"] {
                let err = ::ecdsa::SigningKey::<NistP256>::from_value(with("kty", json!(kty)))
                    .unwrap_err();
                assert!(
                    matches!(err, JsonWebKeyError::KeyType { .. }),
                    "{kty}: {err:?}"
                );
            }
        }

        #[test]
        fn unrelated_members_are_ignored() {
            let mut value = jwk();
            let object = value.as_object_mut().unwrap();
            object.insert("kid".into(), json!("abc"));
            object.insert("use".into(), json!("sig"));
            object.insert("alg".into(), json!("ES256"));

            assert!(::ecdsa::SigningKey::<NistP256>::from_value(value.clone()).is_ok());
            assert!(VerifyingKey::from_value(value).is_ok());
        }
    }
}
