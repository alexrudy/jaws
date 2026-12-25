//! JOSE Header implementation ([RFC 7515][rfc7515])
//!
//! The header format for JOSE, a JSON object with both registered and custom fields.
//!
//! This implementation tries to ensure that your fields are consistent, so e.g. it does
//! not allow you to set the algorithm ("alg") header unless you are actually singing the
//! key.
//!
//! [rfc7515]: https://tools.ietf.org/html/rfc7515

use std::collections::BTreeMap;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use bytes::Bytes;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha256;
use signature::SignatureEncoding;
use url::Url;

use crate::algorithms::AlgorithmIdentifier;
use crate::base64data::Base64JSON;

#[cfg(feature = "fmt")]
use crate::fmt;
use crate::key::{JsonWebKey, JsonWebKeyError};

mod derive;
mod rendered;
mod signed;
mod unsigned;

pub use self::derive::DeriveFromKey;
pub use self::rendered::RenderedHeader;
pub use self::signed::SignedHeader;
pub use self::unsigned::UnsignedHeader;

/// An X.509 certificate from the `x5c` header parameter.
///
/// The certificate is kept as its DER encoding and is not parsed. Parsing and
/// validating the certificate chain is left to the caller, and an embedded certificate
/// must not be trusted to verify a signature without that validation.
///
/// In the JSON header, each certificate is standard base64 (not base64url) with padding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Certificate {
    der: Vec<u8>,
}

impl Certificate {
    /// Create a certificate from its DER encoding.
    pub fn new(der: impl Into<Vec<u8>>) -> Self {
        Self { der: der.into() }
    }

    /// The DER encoding of the certificate.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

impl Serialize for Certificate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&Base64::encode_string(&self.der))
    }
}

impl<'de> Deserialize<'de> for Certificate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let der = Base64::decode_vec(&encoded).map_err(serde::de::Error::custom)?;
        Ok(Self { der })
    }
}

/// The digest of an X.509 certificate's DER encoding, as used by the `x5t` and
/// `x5t#S256` header parameters.
///
/// This is distinct from [crate::key::Thumbprint], which is the RFC 7638 digest of a JWK. A
/// certificate thumbprint needs the certificate, so it cannot be derived from a key.
#[derive(Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CertificateThumbprint<Digest> {
    thumbprint: String,
    digest: std::marker::PhantomData<Digest>,
}

impl<Digest> CertificateThumbprint<Digest> {
    /// Create a certificate thumbprint from a base64url-encoded digest.
    pub fn new(thumbprint: String) -> Self {
        Self {
            thumbprint,
            digest: std::marker::PhantomData,
        }
    }

    /// The base64url-encoded digest.
    pub fn as_str(&self) -> &str {
        &self.thumbprint
    }
}

impl<Digest> CertificateThumbprint<Digest>
where
    Digest: digest::Digest,
{
    /// Compute the thumbprint of a certificate from its DER encoding.
    pub fn from_der(der: &[u8]) -> Self {
        let digest = Digest::digest(der);
        Self::new(Base64UrlUnpadded::encode_string(&digest))
    }
}

impl<Digest> Clone for CertificateThumbprint<Digest> {
    fn clone(&self) -> Self {
        Self::new(self.thumbprint.clone())
    }
}

impl<Digest> std::hash::Hash for CertificateThumbprint<Digest> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.thumbprint.hash(state);
    }
}

impl<Digest> PartialEq for CertificateThumbprint<Digest> {
    fn eq(&self, other: &Self) -> bool {
        self.thumbprint == other.thumbprint
    }
}

impl<Digest> Eq for CertificateThumbprint<Digest> {}

impl<Digest> std::fmt::Display for CertificateThumbprint<Digest> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.thumbprint)
    }
}

impl<Digest> Serialize for CertificateThumbprint<Digest> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.thumbprint)
    }
}

impl<'de, Digest> Deserialize<'de> for CertificateThumbprint<Digest> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The state of a JOSE header with respect to its signature.
pub trait HeaderState {
    /// The state-dependent parameters of the header.
    fn parameters(&self) -> Result<BTreeMap<String, serde_json::Value>, serde_json::Error>;
}

/// Error when constructing a JOSE header.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HeaderError {
    /// A reserved header key was used as a custom header.
    #[error("Key {0} is reserved for registered headers")]
    ReservedKey(&'static str),

    /// An invalid header type was used.
    #[error("invalid header type: {0}")]
    InvalidType(String),

    /// An invalid custom header was used. Custom headers must serialize to object or null
    /// in JSON form, in order to be merged with the registered headers.
    #[error("invalid custom headers: {0} JSON serialized form must be an object or null")]
    InvalidCustomHeaders(&'static str),

    /// An error occurred while serializing the header.
    #[error("unable to serialize header value: {0}")]
    Serde(#[from] serde_json::Error),
}

/// The registered fields of a JOSE header, independent of the signing key.
///
/// This struct represents the registered fields, filled in with a signing
/// key where that is reqiured. This type is used to ensure that fields
/// derived from cryptographic keys are consistent with the keys and algorithms
/// used to sign the entire token. To construct a JOSE header, use the
/// [Header::jwk()] method to set the included JWK, or the [Header::thumbprint()]
/// and [Header::thumbprint_sha256()] methods to set the included X.509 thumbprint.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq, Deserialize)]
struct RegisteredHeaderFields {
    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/jwk_set_url.md"))]
    #[serde(default, rename = "jku", skip_serializing_if = "Option::is_none")]
    jwk_set_url: Option<Url>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/type.md"))]
    #[serde(default, rename = "typ", skip_serializing_if = "Option::is_none")]
    r#type: Option<String>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/key_id.md"))]
    #[serde(default, rename = "kid", skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_url.md"))]
    #[serde(default, rename = "x5u", skip_serializing_if = "Option::is_none")]
    pub certificate_url: Option<Url>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_chain.md"))]
    #[serde(default, rename = "x5c", skip_serializing_if = "Option::is_none")]
    certificate_chain: Option<Vec<Certificate>>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/content_type.md"))]
    #[serde(default, rename = "cty", skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/critical.md"))]
    #[serde(default, rename = "crit", skip_serializing_if = "Option::is_none")]
    critical: Option<Vec<String>>,
}

const REGISTERED_HEADER_KEYS: [&str; 11] = [
    "alg", "jwk", "x5t", "x5t#S256", "jku", "typ", "kid", "x5u", "x5c", "cty", "crit",
];

/// The JOSE Header is a JSON object that represents the cryptographic operations
/// applied to the JWS Protected Header and the JWS Payload and optionally additional
/// properties of the JWS.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header<H, State> {
    #[serde(flatten)]
    pub(crate) state: State,

    /// The set of registered header parameters from [JWS][] and [JWA][].
    ///
    /// This does not include the `alg` parameter, which is handled separately.
    ///
    /// [JWA]: https://datatracker.ietf.org/doc/html/rfc7518
    /// [JWS]: https://datatracker.ietf.org/doc/html/rfc7515
    #[serde(flatten)]
    registered: RegisteredHeaderFields,

    /// The set of unregistered header parameters, which are custom provided
    /// by the type parameter H.
    #[serde(flatten)]
    pub custom: H,
}

// The access pattern used here is to unify the registered, state and custom fields
// so that they appear to be a single struct. Different header states store some fields
// differently (e.g. Algorithm, derived fields), but we want to present a single
// unified type for access and manipulation.
impl<H, State> Header<H, State> {
    /// Access fields on the header
    pub fn access(&self) -> HeaderAccess<'_, H, State> {
        HeaderAccess::new(self)
    }

    /// Access fields on the header in a mutable fashion
    pub fn access_mut(&mut self) -> HeaderAccessMut<'_, H, State> {
        HeaderAccessMut::new(self)
    }
}

impl<H, State> Serialize for Header<H, State>
where
    State: HeaderState,
    H: Serialize,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = self.value().map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

impl<H> Default for Header<H, UnsignedHeader>
where
    H: Default,
{
    fn default() -> Self {
        Self {
            state: UnsignedHeader::default(),
            registered: Default::default(),
            custom: Default::default(),
        }
    }
}

impl<H> Header<H, UnsignedHeader> {
    /// Create a new JOSE header builder with the given custom header.
    pub fn new(custom: H) -> Self {
        Self {
            state: UnsignedHeader::default(),
            registered: Default::default(),
            custom,
        }
    }

    /// Replace the custom header with a new value, preserving other values.
    pub(crate) fn with_custom_header<H2>(self, custom: H2) -> Header<H2, UnsignedHeader> {
        Header {
            state: self.state,
            registered: self.registered,
            custom,
        }
    }

    /// Construct the JOSE header from the builder and signing key.
    ///
    /// `public` supplies the signing key's public JWK, and is only called when a field
    /// is derived from the key.
    pub(crate) fn into_signed_header(
        self,
        algorithm: AlgorithmIdentifier,
        public: &dyn Fn() -> Result<JsonWebKey, JsonWebKeyError>,
    ) -> Result<Header<H, SignedHeader>, signature::Error> {
        let state = SignedHeader {
            algorithm,
            json_web_key: self.state.key.render(public)?,
            thumbprint: self.state.thumbprint,
            thumbprint_sha256: self.state.thumbprint_sha256,
        };

        Ok(Header {
            state,
            registered: self.registered,
            custom: self.custom,
        })
    }
}

impl<H> Header<H, SignedHeader> {
    /// JWK signing algorithm in use.
    pub(crate) fn algorithm(&self) -> &AlgorithmIdentifier {
        &self.state.algorithm
    }

    /// Render a signed JWK header into its rendered
    /// form, where the derived fields have been built
    /// as necessary.
    ///
    /// This will cause the header to "forget" what key and algorithm
    /// are used in the signature, rendering those values literally into
    /// the header.
    ///
    /// `raw` must be the base64url header that was signed. It is kept as-is,
    /// because re-serializing the header may change its bytes.
    pub(crate) fn into_rendered_header(self, raw: Bytes) -> Header<H, RenderedHeader> {
        let state = RenderedHeader {
            raw,
            algorithm: *self.algorithm(),
            key: self.state.json_web_key,
            thumbprint: self.state.thumbprint,
            thumbprint_sha256: self.state.thumbprint_sha256,
        };

        Header {
            state,
            registered: self.registered,
            custom: self.custom,
        }
    }
}

impl<H> Header<H, RenderedHeader> {
    /// JWK signing algorithm in use.
    pub(crate) fn algorithm(&self) -> &AlgorithmIdentifier {
        &self.state.algorithm
    }

    /// Convert a rendered header into a signed header, where the algorithms
    /// must match. This is used when verifying a token, but cannot check
    /// the validity of any other header fields.
    ///
    /// # Panics
    ///
    /// If the key algorithm does not match the header's algorithm.
    #[allow(unused_variables)]
    pub(crate) fn into_signed_header<A, S>(self, key: &A) -> Header<H, SignedHeader>
    where
        A: crate::algorithms::TokenVerifier<S> + ?Sized,
        S: SignatureEncoding,
    {
        if *self.algorithm() != key.identifier() {
            panic!(
                "algorithm mismatch: expected header to have {:?}, got {:?}",
                key.identifier(),
                self.algorithm()
            );
        }

        Header {
            state: SignedHeader {
                algorithm: *self.algorithm(),
                json_web_key: self.state.key,
                thumbprint: self.state.thumbprint,
                thumbprint_sha256: self.state.thumbprint_sha256,
            },
            registered: self.registered,
            custom: self.custom,
        }
    }
}

impl<H, State> Header<H, State>
where
    H: Serialize,
    State: HeaderState,
{
    /// Construct a JOSE header value.
    ///
    /// JOSE headers are JSON objects, so this method will serialize the header
    /// into a JSON object, with keys lexicographically ordered.
    ///
    /// # Panics
    ///
    /// If a registered header were to conflict with a header owned by the type's
    /// [HeaderState] implementation, this method will panic. That should not happen.
    ///
    /// If a custom header is not a JSON object or Null, this method will panic.
    pub(crate) fn value(&self) -> Result<serde_json::Value, HeaderError> {
        // Re-using the parameters map here is important, because it will
        // alphabetize our keys, resulting in a consistent key order in rendered
        // tokens.
        let mut parameters = self.state.parameters()?;
        let header = serde_json::to_value(&self.registered)?;
        let custom = serde_json::to_value(&self.custom)?;

        match header {
            Value::Object(header) => {
                for (key, value) in header {
                    if parameters.insert(key.clone(), value.clone()).is_some() {
                        panic!("duplicate registered header key: {}", key);
                    }
                }
            }
            Value::Null => {}
            _ => unreachable!("registered headers are objects"),
        }

        match custom {
            Value::Object(custom) => {
                for (key, value) in custom {
                    if let Some(key) = REGISTERED_HEADER_KEYS.iter().find(|&&k| k == key) {
                        return Err(HeaderError::ReservedKey(key));
                    }
                    if parameters.insert(key.clone(), value.clone()).is_some() {
                        panic!(
                            "duplicate custom header key (should have errored as a registered key): {}",
                            key
                        );
                    }
                }
            }
            Value::Null => {}
            _ => return Err(HeaderError::InvalidCustomHeaders(std::any::type_name::<H>())),
        };

        let mut map = serde_json::Map::new();
        map.extend(parameters);
        Ok(map.into())
    }

    /// The JOSE header value, serialized into compact form, used for signing.
    pub(crate) fn message(&self) -> Result<String, serde_json::Error> {
        Base64JSON(&self).serialized_value()
    }
}

#[cfg(feature = "fmt")]
impl<H, State> fmt::JWTFormat for Header<H, State>
where
    H: Serialize,
    State: HeaderState,
{
    fn fmt<W: std::fmt::Write>(&self, f: &mut fmt::IndentWriter<'_, W>) -> std::fmt::Result {
        let value = self.value().expect("valid header values");

        Base64JSON(value).fmt(f)
    }
}

/// Access to the header fields of a JOSE header.
#[derive(Debug)]
#[must_use = "header access should be used immediately"]
pub struct HeaderAccess<'h, H, State> {
    header: &'h Header<H, State>,
}

impl<'h, H, State> HeaderAccess<'h, H, State> {
    pub(crate) fn new(header: &'h Header<H, State>) -> Self {
        Self { header }
    }

    /// Custom header values. The type of this field is determined by the
    /// type parameter H in the token, and can be used for any arbitrary
    /// JSON values which should be included in the signature.
    ///
    /// Using a custom header value which conflicts with a registered header
    /// value will result in an error when signing the token.
    pub fn custom(&self) -> &H {
        &self.header.custom
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/jwk_set_url.md"))]
    pub fn jwk_set_url(&self) -> Option<&'h Url> {
        self.header.registered.jwk_set_url.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/type.md"))]
    pub fn r#type(&self) -> Option<&'h str> {
        self.header.registered.r#type.as_deref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/key_id.md"))]
    pub fn key_id(&self) -> Option<&'h str> {
        self.header.registered.key_id.as_deref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_url.md"))]
    pub fn certificate_url(&self) -> Option<&'h Url> {
        self.header.registered.certificate_url.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_chain.md"))]
    pub fn certificate_chain(&self) -> Option<&'h [Certificate]> {
        self.header.registered.certificate_chain.as_deref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/content_type.md"))]
    pub fn content_type(&self) -> Option<&'h str> {
        self.header.registered.content_type.as_deref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/critical.md"))]
    pub fn critical(&self) -> Option<&'h [String]> {
        self.header.registered.critical.as_deref()
    }
}

impl<'h, H> HeaderAccess<'h, H, UnsignedHeader> {
    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/json_web_key.md"))]
    pub fn key(&self) -> &'h DeriveFromKey<JsonWebKey> {
        &self.header.state.key
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint.md"))]
    pub fn thumbprint(&self) -> Option<&'h CertificateThumbprint<Sha1>> {
        self.header.state.thumbprint.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint_sha256.md"))]
    pub fn thumbprint_sha256(&self) -> Option<&'h CertificateThumbprint<Sha256>> {
        self.header.state.thumbprint_sha256.as_ref()
    }
}

impl<'h, H> HeaderAccess<'h, H, SignedHeader> {
    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/algorithm.md"))]
    pub fn algorithm(&self) -> &'h AlgorithmIdentifier {
        self.header.algorithm()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/json_web_key.md"))]
    pub fn key(&self) -> Option<&'h JsonWebKey> {
        self.header.state.json_web_key.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint.md"))]
    pub fn thumbprint(&self) -> Option<&'h CertificateThumbprint<Sha1>> {
        self.header.state.thumbprint.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint_sha256.md"))]
    pub fn thumbprint_sha256(&self) -> Option<&'h CertificateThumbprint<Sha256>> {
        self.header.state.thumbprint_sha256.as_ref()
    }
}

impl<'h, H> HeaderAccess<'h, H, RenderedHeader> {
    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/algorithm.md"))]
    pub fn algorithm(&self) -> &'h AlgorithmIdentifier {
        self.header.algorithm()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/json_web_key.md"))]
    pub fn key(&self) -> Option<&'h JsonWebKey> {
        self.header.state.key.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint.md"))]
    pub fn thumbprint(&self) -> Option<&'h CertificateThumbprint<Sha1>> {
        self.header.state.thumbprint.as_ref()
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint_sha256.md"))]
    pub fn thumbprint_sha256(&self) -> Option<&'h CertificateThumbprint<Sha256>> {
        self.header.state.thumbprint_sha256.as_ref()
    }
}

#[cfg(feature = "fmt")]
impl<H, State> fmt::JWTFormat for HeaderAccess<'_, H, State>
where
    H: Serialize,
    State: HeaderState,
{
    fn fmt<W: std::fmt::Write>(&self, f: &mut fmt::IndentWriter<'_, W>) -> std::fmt::Result {
        <Header<H, State> as fmt::JWTFormat>::fmt(self.header, f)
    }
}

/// Mutable access to header fields of a JOSE header.
#[must_use = "header access should be used immediately"]
pub struct HeaderAccessMut<'h, H, State> {
    header: &'h mut Header<H, State>,
}

impl<'h, H, State> HeaderAccessMut<'h, H, State> {
    pub(crate) fn new(header: &'h mut Header<H, State>) -> Self {
        Self { header }
    }

    /// Custom header values. The type of this field is determined by the
    /// type parameter H in the token, and can be used for any arbitrary
    /// JSON values which should be included in the signature.
    ///
    /// Using a custom header value which conflicts with a registered header
    /// value will result in an error when signing the token.
    pub fn custom(self) -> &'h mut H {
        &mut self.header.custom
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/jwk_set_url.md"))]
    pub fn jwk_set_url(self) -> &'h mut Option<Url> {
        &mut self.header.registered.jwk_set_url
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/type.md"))]
    pub fn r#type(self) -> &'h mut Option<String> {
        &mut self.header.registered.r#type
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/key_id.md"))]
    pub fn key_id(self) -> &'h mut Option<String> {
        &mut self.header.registered.key_id
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_url.md"))]
    pub fn certificate_url(self) -> &'h mut Option<Url> {
        &mut self.header.registered.certificate_url
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/certificate_chain.md"))]
    pub fn certificate_chain(self) -> &'h mut Option<Vec<Certificate>> {
        &mut self.header.registered.certificate_chain
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/content_type.md"))]
    pub fn content_type(self) -> &'h mut Option<String> {
        &mut self.header.registered.content_type
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/critical.md"))]
    pub fn critical(self) -> &'h mut Option<Vec<String>> {
        &mut self.header.registered.critical
    }
}

impl<'h, H> HeaderAccessMut<'h, H, UnsignedHeader> {
    /// Reset all the non-custom header values to their defaults.
    pub fn reset_registered_headers(&mut self) {
        self.header.registered = Default::default();
        self.header.state = Default::default();
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/json_web_key.md"))]
    pub fn key(self) -> &'h mut DeriveFromKey<JsonWebKey> {
        &mut self.header.state.key
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint.md"))]
    pub fn thumbprint(self) -> &'h mut Option<CertificateThumbprint<Sha1>> {
        &mut self.header.state.thumbprint
    }

    #[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/jose/thumbprint_sha256.md"))]
    pub fn thumbprint_sha256(self) -> &'h mut Option<CertificateThumbprint<Sha256>> {
        &mut self.header.state.thumbprint_sha256
    }
}
