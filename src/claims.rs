//! Claims for a JWT.
//!
//! Claims are one kind of loosely specified payload for a JWT.
//! The set of registered claims is defined in [RFC 7519][], and can
//! be extended with both public and private claims.
//!
//! [RegisteredClaims] provides a data model for the set of known
//! registered claims, with optional fields. Since some claims can be any
//! JSON value type, the fields are generic over the type of the contents.
//!
//! [Claims] wraps [RegisteredClaims] with a set of custom claims, which
//! can be any struct which implements [serde::Serialize] and produces
//! valid JSON.
//!
//! [RFC 7519]: https://tools.ietf.org/html/rfc7519#section-4
use serde::{Deserialize, Serialize};

#[cfg(feature = "fmt")]
use crate::fmt;

/// Serializer/deserializer for [jiff::Timestamp] values.
///
/// Use via `with = "jaws::claims::jiff_jwt_serde"` on an `Option<Timestamp>` field.
pub mod jiff_jwt_serde {
    use serde::{Deserialize, Serialize, de};

    /// Serializer for [jiff::Timestamp] values as `i64` seconds since the Unix epoch.
    ///
    /// This is the format used in JWT claims.
    pub fn serialize<S>(timestamp: &jiff::Timestamp, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        timestamp.as_second().serialize(serializer)
    }

    /// A NumericDate from RFC 7519 section 2: seconds since the Unix epoch, which
    /// may include a fractional part.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumericDate {
        Integer(i64),
        Fractional(f64),
    }

    impl NumericDate {
        fn into_timestamp<E: de::Error>(self) -> Result<jiff::Timestamp, E> {
            match self {
                NumericDate::Integer(secs) => jiff::Timestamp::from_second(secs).map_err(E::custom),
                NumericDate::Fractional(secs) => {
                    if !secs.is_finite() {
                        return Err(E::custom("NumericDate must be a finite number"));
                    }
                    let whole = secs.trunc();
                    let nanos = ((secs - whole) * 1e9).round() as i64;
                    jiff::Timestamp::from_second(whole as i64)
                        .and_then(|t| t.checked_add(jiff::SignedDuration::from_nanos(nanos)))
                        .map_err(E::custom)
                }
            }
        }
    }

    /// Deserializer for [jiff::Timestamp] values as seconds since the Unix epoch.
    ///
    /// Accepts both integer and fractional seconds, as RFC 7519 allows.
    /// This is the format used in JWT claims.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<jiff::Timestamp, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        NumericDate::deserialize(deserializer).and_then(NumericDate::into_timestamp)
    }

    /// Serializer/deserializer for [jiff::Timestamp] values.
    ///
    /// Use via `with = "jaws::claims::jiff_jwt_serde::opt"` on an `Option<Timestamp>` field.
    pub mod opt {
        use serde::{Deserialize, Serialize};

        /// Serializer for `Option<jiff::Timestamp>` values as `i64` seconds since the Unix epoch.
        ///
        /// This is the format used in JWT claims.
        pub fn serialize<S>(
            timestamp: &Option<jiff::Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            timestamp.map(|t| t.as_second()).serialize(serializer)
        }

        /// Deserializer for `Option<jiff::Timestamp>` values as seconds since the Unix epoch.
        ///
        /// Accepts both integer and fractional seconds, as RFC 7519 allows.
        /// This is the format used in JWT claims.
        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<jiff::Timestamp>, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            Option::<super::NumericDate>::deserialize(deserializer)?
                .map(super::NumericDate::into_timestamp::<D::Error>)
                .transpose()
        }
    }
}
/// The audience claim, `aud`, from RFC 7519 section 4.1.3.
///
/// The claim may be a single string or an array of strings. A single string
/// round-trips as a string, and an array round-trips as an array.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience, serialized as a JSON string.
    One(String),
    /// Several audiences, serialized as a JSON array.
    Many(Vec<String>),
}

/// The default is an empty array. Serde needs `Default` for the generic
/// `aud` field, but an absent `aud` is `None`, so this value is not
/// normally produced.
impl Default for Audience {
    fn default() -> Self {
        Audience::Many(Vec::new())
    }
}

impl From<String> for Audience {
    fn from(value: String) -> Self {
        Audience::One(value)
    }
}

impl From<&str> for Audience {
    fn from(value: &str) -> Self {
        Audience::One(value.to_string())
    }
}

impl From<Vec<String>> for Audience {
    fn from(value: Vec<String>) -> Self {
        Audience::Many(value)
    }
}

/// The signed header values for the JWS which are common to each
/// request.
///
/// Fields which are `None` are left out of the regsitered header.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegisteredClaims<ISS = String, SUB = String, AUD = Audience, JTI = String> {
    /// Claim issuer identifies the principal that issued the
    /// JWT.  The processing of this claim is generally application specific.
    /// The "iss" value is a case-sensitive string containing a StringOrURI
    /// value.  Use of this claim is OPTIONAL.
    #[serde(default, rename = "iss", skip_serializing_if = "Option::is_none")]
    pub issuer: Option<ISS>,

    /// Claim subject identifies the principal that is the
    /// subject of the JWT.  The claims in a JWT are normally statements
    /// about the subject.  The subject value MUST either be scoped to be
    /// locally unique in the context of the issuer or be globally unique.
    /// The processing of this claim is generally application specific.  The
    /// "sub" value is a case-sensitive string containing a StringOrURI
    /// value.  Use of this claim is OPTIONAL.
    #[serde(default, rename = "sub", skip_serializing_if = "Option::is_none")]
    pub subject: Option<SUB>,

    /// The "aud" (audience) claim identifies the recipients that the JWT is
    /// intended for. Each principal intended to process the JWT MUST identify
    /// itself with a value in the audience claim. If the principal processing
    /// the claim does not identify itself with a value in the "aud" claim when
    /// this claim is present, then the JWT MUST be rejected. In the general
    /// case, the "aud" value is an array of case- sensitive strings, each
    /// containing a StringOrURI value. In the special case when the JWT has one
    /// audience, the "aud" value MAY be a single case-sensitive string containing
    /// a StringOrURI value. The interpretation of audience values is generally
    /// application specific. Use of this claim is OPTIONAL.
    #[serde(default, rename = "aud", skip_serializing_if = "Option::is_none")]
    pub audience: Option<AUD>,

    /// The "exp" (expiration time) claim identifies the expiration time on or
    /// after which the JWT MUST NOT be accepted for processing. The processing
    /// of the "exp" claim requires that the current date/time MUST be before
    /// the expiration date/time listed in the "exp" claim. Implementers MAY
    /// provide for some small leeway, usually no more than a few minutes, to
    /// account for clock skew. Its value MUST be a number containing a
    /// NumericDate value. Use of this claim is OPTIONAL.
    #[serde(
        default,
        rename = "exp",
        skip_serializing_if = "Option::is_none",
        with = "jiff_jwt_serde::opt"
    )]
    pub expiration: Option<jiff::Timestamp>,

    /// The "nbf" (not before) claim identifies the time before which the JWT
    /// MUST NOT be accepted for processing. The processing of the "nbf" claim
    /// requires that the current date/time MUST be after or equal to the
    /// not-before date/time listed in the "nbf" claim. Implementers MAY provide
    /// for some small leeway, usually no more than a few minutes, to account
    /// for clock skew. Its value MUST be a number containing a NumericDate value.
    /// Use of this claim is OPTIONAL.
    #[serde(
        default,
        rename = "nbf",
        skip_serializing_if = "Option::is_none",
        with = "jiff_jwt_serde::opt"
    )]
    pub not_before: Option<jiff::Timestamp>,

    /// The "iat" (issued at) claim identifies the time at which the JWT was
    /// issued.  This claim can be used to determine the age of the JWT.  Its
    /// value MUST be a number containing a NumericDate value.  Use of this
    /// claim is OPTIONAL.
    #[serde(
        default,
        rename = "iat",
        skip_serializing_if = "Option::is_none",
        with = "jiff_jwt_serde::opt"
    )]
    pub issued_at: Option<jiff::Timestamp>,

    /// The "jti" (JWT ID) claim provides a unique identifier for the JWT. The identifier value MUST be assigned in a manner that ensures that there is a negligible probability that the same value will be accidentally assigned to a different data object; if the application uses multiple issuers, collisions MUST be prevented among values produced by different issuers as well. The "jti" claim can be used to prevent the JWT from being replayed. The "jti" value is a case- sensitive string. Use of this claim is OPTIONAL.
    #[serde(default, rename = "jti", skip_serializing_if = "Option::is_none")]
    pub token_id: Option<JTI>,
}

/// Represents errors that can occur during claim validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimValidationError {
    /// The claims have expired.
    #[error("claims expired at {0}")]
    Expired(jiff::Timestamp),

    /// The claims are not yet valid.
    #[error("claims not yet valid until {0}")]
    NotYetValid(jiff::Timestamp),
}

impl<ISS, SUB, AUD, JTI> RegisteredClaims<ISS, SUB, AUD, JTI> {
    /// Validates the timestamps as of the given time.
    pub fn validate_timestamps_as_of(
        &self,
        now: jiff::Timestamp,
    ) -> Result<(), ClaimValidationError> {
        if let Some(expiration) = &self.expiration
            && now >= *expiration
        {
            return Err(ClaimValidationError::Expired(*expiration));
        }
        if let Some(not_before) = &self.not_before
            && now < *not_before
        {
            return Err(ClaimValidationError::NotYetValid(*not_before));
        }
        Ok(())
    }
}

impl<ISS, SUB, AUD, JTI> Default for RegisteredClaims<ISS, SUB, AUD, JTI> {
    fn default() -> Self {
        Self {
            issuer: None,
            subject: None,
            audience: None,
            expiration: None,
            not_before: None,
            issued_at: None,
            token_id: None,
        }
    }
}

#[cfg(feature = "fmt")]
impl<ISS, SUB, AUD, JTI> fmt::JWTFormat for RegisteredClaims<ISS, SUB, AUD, JTI>
where
    ISS: Serialize,
    SUB: Serialize,
    AUD: Serialize,
    JTI: Serialize,
{
    fn fmt<W: fmt::Write>(&self, f: &mut fmt::IndentWriter<'_, W>) -> fmt::Result {
        f.write_json(&self)
    }
}

/// The claims for the JWS.
///
/// Claims are one kind of loosely specified payload for a JWT.
/// They consist of "registered" header values, specified in RFC 7519,
/// and a set of custom claims, which can be any arbitrary key-value
/// pairs seializable as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct Claims<C, ISS = String, SUB = String, AUD = Audience, JTI = String> {
    /// Registered claims, which are enumerated specifically. See [RegisteredClaims].
    #[serde(default, flatten)]
    pub registered: RegisteredClaims<ISS, SUB, AUD, JTI>,

    /// Custom claims, which are any arbitrary JSON objects. Custom claims must implement
    /// `Serialize` to be used to create JWT tokens. `Deserialize` is required to read
    /// custom claims.
    #[serde(flatten)]
    pub claims: C,
}

impl<C, ISS, SUB, AUD, JTI> Default for Claims<C, ISS, SUB, AUD, JTI>
where
    C: Default,
{
    fn default() -> Self {
        Self {
            registered: Default::default(),
            claims: Default::default(),
        }
    }
}

impl<C, ISS, SUB, AUD, JTI> Claims<C, ISS, SUB, AUD, JTI> {
    /// Create a new set of claims. Claims can also be created by constructing the
    /// struct literal.
    pub fn new(registered: RegisteredClaims<ISS, SUB, AUD, JTI>, claims: C) -> Self {
        Self { registered, claims }
    }
}

impl<T> From<T> for Claims<T> {
    fn from(value: T) -> Self {
        Claims {
            registered: Default::default(),
            claims: value,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
    struct CustomClaims {
        foo: String,
    }

    #[test]
    fn claim_iss_integer() {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
        struct CustomClaims {
            foo: String,
        }

        let claims = Claims::new(
            RegisteredClaims::<i32> {
                issuer: Some(123),
                ..Default::default()
            },
            CustomClaims {
                foo: "bar".to_string(),
            },
        );

        let json = serde_json::to_value(claims).unwrap();
        assert_eq!(json, json!({"iss":123,"foo":"bar"}));
    }

    #[test]
    fn claim_nbf() {
        let claims = Claims::new(
            RegisteredClaims::<()> {
                not_before: "2023-04-18T21:54:39Z"
                    .parse::<jiff::Timestamp>()
                    .map(Into::into)
                    .ok(),
                ..Default::default()
            },
            CustomClaims {
                foo: "bar".to_string(),
            },
        );

        let json = serde_json::to_value(claims).unwrap();
        assert_eq!(json["nbf"].as_i64(), Some(1681854879), "{json:?}");
    }

    #[test]
    fn deserialize_standard_claims_with_array_audience() {
        let registered: RegisteredClaims = serde_json::from_value(json!({
            "iss": "issuer",
            "aud": ["first", "second"],
            "exp": 1681854879,
        }))
        .unwrap();

        assert_eq!(
            registered.audience,
            Some(Audience::Many(vec!["first".into(), "second".into()]))
        );
        assert_eq!(
            registered.expiration,
            Some(jiff::Timestamp::from_second(1681854879).unwrap())
        );
    }

    #[test]
    fn deserialize_standard_claims_with_string_audience() {
        let registered: RegisteredClaims = serde_json::from_value(json!({
            "aud": "only",
        }))
        .unwrap();

        assert_eq!(registered.audience, Some(Audience::One("only".into())));
    }

    #[test]
    fn deserialize_claims_with_fractional_numeric_dates() {
        let claims: Claims<CustomClaims> = serde_json::from_value(json!({
            "exp": 1681854879.5,
            "nbf": 1681854879,
            "iat": 1681854878.25,
            "foo": "bar",
        }))
        .unwrap();

        let expiration = claims.registered.expiration.unwrap();
        assert_eq!(expiration.as_second(), 1681854879);
        assert_eq!(expiration.subsec_nanosecond(), 500_000_000);

        let not_before = claims.registered.not_before.unwrap();
        assert_eq!(not_before.as_second(), 1681854879);
        assert_eq!(not_before.subsec_nanosecond(), 0);

        let issued_at = claims.registered.issued_at.unwrap();
        assert_eq!(issued_at.as_second(), 1681854878);
        assert_eq!(issued_at.subsec_nanosecond(), 250_000_000);
    }

    #[test]
    fn validate_claim_exp() {
        let claims = RegisteredClaims::<()> {
            expiration: "2023-04-18T21:54:39Z".parse::<jiff::Timestamp>().ok(),
            ..Default::default()
        };

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T21:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_err(),
            "Claim expires at boundary"
        );

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T20:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_ok(),
            "Claim not expired"
        );

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T22:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_err(),
            "Claim expired"
        );
    }

    #[test]
    fn validate_claim_nbf() {
        let claims = RegisteredClaims::<()> {
            not_before: "2023-04-18T21:54:39Z".parse::<jiff::Timestamp>().ok(),
            ..Default::default()
        };

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T20:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_err(),
            "Claim not before boundary"
        );

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T21:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_ok(),
            "Claim valid on boundary (nbf is inclusive)"
        );

        assert!(
            claims
                .validate_timestamps_as_of(
                    "2023-04-18T22:54:39Z".parse::<jiff::Timestamp>().unwrap()
                )
                .is_ok(),
            "Claim not expired"
        );
    }
}
