//! JWT token formats.
//!
//! This module defines the token formats supported by this crate.

use std::fmt::Write;

use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, ser};
use signature::SignatureEncoding;

use super::{HasSignature, MaybeSigned, Unverified};
use super::{Payload, Token};
use crate::algorithms::SignatureBytes;
use crate::base64data::{Base64JSON, Base64Signature, DecodeError};
use crate::jose::{Header, HeaderState, RenderedHeader};

/// A token format that serializes the token as a compact string.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compact;

impl Compact {
    /// Creates a new `Compact` token format.
    ///
    /// Since no extra information is needed, the header and payload
    /// are stored in the token itself.
    pub fn new() -> Compact {
        Compact
    }
}

/// A token format that serializes the token as a single JSON object, with the
/// unprotected header as the `header` member (RFC 7515 §7.2.2). The member is
/// omitted when the unprotected header is empty, and is optional when parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatUnprotected<U> {
    unprotected: U,
}

impl<U> FlatUnprotected<U> {
    /// Creates a new `Flat` token format with the given unprotected header.
    pub fn new(unprotected: U) -> Self {
        Self { unprotected }
    }

    /// Returns a reference to the unprotected header.
    pub fn unprotected(&self) -> &U {
        &self.unprotected
    }

    /// Returns a mutable reference to the unprotected header.
    pub fn unprotected_mut(&mut self) -> &mut U {
        &mut self.unprotected
    }
}

/// A token format that serializes the token as a single JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flat;

/// Error returned when a token cannot be formatted as a string.
///
/// This error can occur when serializing the header or payload, or
/// when writing to the writer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenFormattingError {
    /// An error occured while serailizing the header or payload.
    /// This indicates that something is probably wrong with your
    /// custom header types.
    #[error("serializing: {0}")]
    Serialization(#[from] serde_json::Error),

    /// An error occured while writing to the writer.
    #[error("io: {0}")]
    IO(#[from] std::fmt::Error),
}

/// Error returned when a token cannot be parsed from a string.
///
/// This error can occur when deserializing the header or payload
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenParseError {
    /// Unable to find the header in the raw data.
    #[error("missing header")]
    MissingHeader,

    /// Unable to find the payload in the raw data.
    #[error("missing payload")]
    MissingPayload,

    /// Unable to find the signature in the raw data.
    #[error("missing signature")]
    MissingSignature,

    /// An error occured while decoding the data as UTF-8.
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),

    /// An error occured while decoding the base64 data.
    #[error(transparent)]
    Base64(#[from] DecodeError),

    /// An error occured while deserializing the header.
    #[error(transparent)]
    Json(#[from] serde_json::Error),

    /// An error occured while deserializing the header.
    #[error("unexpected JSON value for {0}: {1}")]
    UnexpectedJSONValue(&'static str, serde_json::Value),

    /// The token has a non-empty unprotected `header` member, which the [`Flat`]
    /// format cannot hold. Parse it with [`FlatUnprotected`] instead.
    #[error("flat token has an unprotected header; parse it with FlatUnprotected")]
    UnprotectedHeader,
}

/// Trait for token formats, defining how they are serialized.
pub trait TokenFormat {
    /// Render the token to the given writer.
    fn render<S>(
        &self,
        writer: &mut impl Write,
        token: &Token<impl Serialize, S, Self>,
    ) -> Result<(), TokenFormattingError>
    where
        Self: Sized,
        S: HasSignature,
        <S as MaybeSigned>::Header: Serialize,
        <S as MaybeSigned>::HeaderState: HeaderState;

    /// Parse the token from a slice.
    fn parse<P, H>(data: Bytes) -> Result<Token<P, Unverified<H>, Self>, TokenParseError>
    where
        P: DeserializeOwned,
        H: DeserializeOwned,
        Self: Sized;
}

impl TokenFormat for Compact {
    fn render<S>(
        &self,
        writer: &mut impl Write,
        token: &Token<impl Serialize, S, Self>,
    ) -> Result<(), TokenFormattingError>
    where
        Self: Sized,
        S: HasSignature,
        <S as MaybeSigned>::Header: Serialize,
        <S as MaybeSigned>::HeaderState: HeaderState,
    {
        let header = String::from_utf8_lossy(token.state.encoded_header());
        let payload = String::from_utf8_lossy(token.state.encoded_payload());
        let signature = Base64Signature(SignatureBytes::from(
            token.state.signature().to_bytes().as_ref(),
        ))
        .serialized_value()?;
        write!(writer, "{}.{}.{}", header, payload, signature)?;
        Ok(())
    }

    fn parse<P, H>(data: Bytes) -> Result<Token<P, Unverified<H>, Self>, TokenParseError>
    where
        P: DeserializeOwned,
        H: DeserializeOwned,
        Self: Sized,
    {
        let mut parts = data.splitn(3, |&b| b == b'.');
        let header = {
            let b64_header =
                std::str::from_utf8(parts.next().ok_or(TokenParseError::MissingHeader)?)?;

            let wrapped_header = Base64JSON::<Header<H, RenderedHeader>>::parse(b64_header)?;
            let mut header = wrapped_header.data;
            header.state.raw = wrapped_header.bytes;
            header
        };

        let (payload, raw_payload) = {
            let b64_payload: &str =
                std::str::from_utf8(parts.next().ok_or(TokenParseError::MissingPayload)?)?;
            let payload: Payload<P> = Payload::parse(b64_payload)?;
            let raw_payload: Vec<u8> = b64_payload.as_bytes().into();
            (payload, raw_payload)
        };

        let signature = {
            let signature = parts.next().ok_or(TokenParseError::MissingSignature)?;
            let signature: Base64Signature<SignatureBytes> =
                Base64Signature::parse(std::str::from_utf8(signature)?)?;
            signature
        };

        Ok(Token {
            payload,
            state: Unverified {
                header,
                signature,
                payload: raw_payload.into(),
            },
            fmt: Compact,
        })
    }
}

/// The `header` member of a flat token, or `None` when the unprotected header is
/// empty. RFC 7515 §7.2.1 says the member must be absent in that case.
///
/// A header is empty when it serializes to `null` or to an empty JSON object.
fn unprotected_member<U: Serialize>(
    unprotected: &U,
) -> Result<Option<serde_json::Value>, serde_json::Error> {
    let value = serde_json::to_value(unprotected)?;
    Ok(if is_empty_header(&value) {
        None
    } else {
        Some(value)
    })
}

/// Whether a JSON header value is empty: `null` or an object with no members.
fn is_empty_header(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Object(members) => members.is_empty(),
        _ => false,
    }
}

#[derive(Debug, Serialize)]
struct FlatToken {
    payload: String,
    protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<serde_json::Value>,
    signature: String,
}

impl<U> TokenFormat for FlatUnprotected<U>
where
    U: Serialize + DeserializeOwned,
{
    fn render<S>(
        &self,
        writer: &mut impl Write,
        token: &Token<impl Serialize, S, Self>,
    ) -> Result<(), TokenFormattingError>
    where
        Self: Sized,
        S: HasSignature,
        <S as MaybeSigned>::Header: Serialize,
        <S as MaybeSigned>::HeaderState: HeaderState,
    {
        let flat = FlatToken {
            payload: String::from_utf8_lossy(token.state.encoded_payload()).into_owned(),
            protected: String::from_utf8_lossy(token.state.encoded_header()).into_owned(),
            header: unprotected_member(&self.unprotected)?,
            signature: Base64Signature(SignatureBytes::from(
                token.state.signature().to_bytes().as_ref(),
            ))
            .serialized_value()?,
        };

        let data = serde_json::to_string(&flat)?;
        write!(writer, "{}", data)?;

        Ok(())
    }

    fn parse<P, H>(data: Bytes) -> Result<Token<P, Unverified<H>, Self>, TokenParseError>
    where
        P: DeserializeOwned,
        H: DeserializeOwned,
        Self: Sized,
    {
        let value: serde_json::Value = serde_json::from_slice(&data)?;
        let serde_json::Value::Object(mut object): serde_json::Value = value else {
            return Err(TokenParseError::UnexpectedJSONValue("token", value));
        };

        let Token { payload, state, .. } = parse_flat_common_values(&mut object)?;

        // The member is optional: when it is absent the unprotected header is empty,
        // so `U` is read from `null`. Types that accept `null` (such as `()`, `Option`
        // and `serde_json::Value`) therefore parse header-less tokens.
        let unprotected = object.remove("header").unwrap_or(serde_json::Value::Null);
        let unprotected: U = serde_json::from_value(unprotected)?;

        Ok(Token {
            payload,
            state,
            fmt: FlatUnprotected { unprotected },
        })
    }
}

impl<P, S, U> Serialize for Token<P, S, FlatUnprotected<U>>
where
    S: HasSignature,
    <S as MaybeSigned>::Header: Serialize,
    <S as MaybeSigned>::HeaderState: HeaderState,
    U: Serialize + DeserializeOwned,
    P: Serialize,
{
    fn serialize<Ser>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error>
    where
        Ser: ser::Serializer,
    {
        let signature = Base64Signature(SignatureBytes::from(
            self.state.signature().to_bytes().as_ref(),
        ))
        .serialized_value()
        .map_err(ser::Error::custom)?;

        let flat = FlatToken {
            payload: String::from_utf8_lossy(self.state.encoded_payload()).into_owned(),
            protected: String::from_utf8_lossy(self.state.encoded_header()).into_owned(),
            header: unprotected_member(&self.fmt.unprotected).map_err(ser::Error::custom)?,
            signature,
        };

        flat.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FlatSimpleToken {
    payload: String,
    protected: String,
    signature: String,
}

impl TokenFormat for Flat {
    fn render<S>(
        &self,
        writer: &mut impl Write,
        token: &Token<impl Serialize, S, Self>,
    ) -> Result<(), TokenFormattingError>
    where
        Self: Sized,
        S: HasSignature,
        <S as MaybeSigned>::Header: Serialize,
        <S as MaybeSigned>::HeaderState: HeaderState,
    {
        let flat = FlatSimpleToken {
            payload: String::from_utf8_lossy(token.state.encoded_payload()).into_owned(),
            protected: String::from_utf8_lossy(token.state.encoded_header()).into_owned(),
            signature: Base64Signature(SignatureBytes::from(
                token.state.signature().to_bytes().as_ref(),
            ))
            .serialized_value()?,
        };

        let data = serde_json::to_string(&flat)?;
        write!(writer, "{}", data)?;

        Ok(())
    }

    fn parse<P, H>(data: Bytes) -> Result<Token<P, Unverified<H>, Self>, TokenParseError>
    where
        P: DeserializeOwned,
        H: DeserializeOwned,
        Self: Sized,
    {
        let value: serde_json::Value = serde_json::from_slice(&data)?;
        let serde_json::Value::Object(mut object): serde_json::Value = value else {
            return Err(TokenParseError::UnexpectedJSONValue("token", value));
        };
        // An empty unprotected header carries no data, so it is discarded. A
        // non-empty one cannot be represented by `Flat`, and is refused rather than lost.
        if object
            .remove("header")
            .is_some_and(|header| !is_empty_header(&header))
        {
            return Err(TokenParseError::UnprotectedHeader);
        }
        parse_flat_common_values(&mut object)
    }
}

fn parse_flat_common_values<P, H>(
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<Token<P, Unverified<H>, Flat>, TokenParseError>
where
    P: DeserializeOwned,
    H: DeserializeOwned,
{
    let header = {
        let protected = object
            .get("protected")
            .ok_or(TokenParseError::MissingHeader)?;
        let protected =
            Base64JSON::<Header<H, RenderedHeader>>::parse(protected.as_str().ok_or_else(
                || TokenParseError::UnexpectedJSONValue("header", protected.clone()),
            )?)?;
        let mut header = protected.data;
        header.state.raw = protected.bytes;
        header
    };

    let (payload, raw_payload) = {
        let value_payload = object
            .remove("payload")
            .ok_or(TokenParseError::MissingPayload)?;
        let b64_payload = value_payload.as_str().ok_or_else(|| {
            TokenParseError::UnexpectedJSONValue("payload", value_payload.clone())
        })?;

        let payload: Payload<P> = Payload::parse(b64_payload)?;
        let raw_payload: Vec<u8> = b64_payload.as_bytes().into();
        (payload, raw_payload)
    };

    let signature = {
        let signature = object
            .remove("signature")
            .ok_or(TokenParseError::MissingSignature)?;
        let signature: Base64Signature<SignatureBytes> =
            Base64Signature::parse(signature.as_str().ok_or_else(|| {
                TokenParseError::UnexpectedJSONValue("signature", signature.clone())
            })?)?;
        signature
    };

    Ok(Token {
        payload,
        state: Unverified {
            header,
            signature,
            payload: raw_payload.into(),
        },
        fmt: Flat,
    })
}

impl<P, S> Serialize for Token<P, S, Flat>
where
    S: HasSignature,
    <S as MaybeSigned>::Header: Serialize,
    <S as MaybeSigned>::HeaderState: HeaderState,
    P: Serialize,
{
    fn serialize<Ser>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error>
    where
        Ser: ser::Serializer,
    {
        let signature = Base64Signature(SignatureBytes::from(
            self.state.signature().to_bytes().as_ref(),
        ))
        .serialized_value()
        .map_err(ser::Error::custom)?;

        let flat = FlatSimpleToken {
            payload: String::from_utf8_lossy(self.state.encoded_payload()).into_owned(),
            protected: String::from_utf8_lossy(self.state.encoded_header()).into_owned(),
            signature,
        };

        flat.serialize(serializer)
    }
}

impl From<Compact> for Flat {
    fn from(_: Compact) -> Self {
        Flat
    }
}

impl From<Compact> for FlatUnprotected<()> {
    fn from(_: Compact) -> Self {
        FlatUnprotected { unprotected: () }
    }
}

impl<U> From<FlatUnprotected<U>> for Flat {
    fn from(_: FlatUnprotected<U>) -> Self {
        Flat
    }
}

impl<U> From<FlatUnprotected<U>> for Compact {
    fn from(_: FlatUnprotected<U>) -> Self {
        Compact
    }
}

impl From<Flat> for Compact {
    fn from(_: Flat) -> Self {
        Compact
    }
}

impl From<Flat> for FlatUnprotected<()> {
    fn from(_: Flat) -> Self {
        FlatUnprotected { unprotected: () }
    }
}
