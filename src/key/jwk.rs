//! JWK key types for deserializing from a JSON Web Key (JWK)
//!
//! The enums in this module are generated from the table passed to `web_keys!`, at the
//! bottom of this file. To add an algorithm, add a row to that table and implement
//! [`FromFamilyKey`] for its signing and verifying keys in [`crate::algorithms`].

use serde::{Deserialize, Serialize};
use signature::Keypair;

#[cfg(feature = "rand")]
use crate::algorithms::RandomizedTokenSigner;
#[cfg(feature = "none")]
use crate::algorithms::none::NoneAlgorithm;
use crate::{
    SignatureBytes, TokenSigner, TokenVerifier,
    algorithms::{AlgorithmIdentifier, DynJsonWebAlgorithm},
};

use super::{
    DeserializeJWK, DynJwkKeyType, IntoSigningKey, IntoVerifyingKey, JsonWebKey, JsonWebKeyError,
    KeyType, Parameters, SerializeJWK, UnsupportedAlgorithmError,
};

#[cfg(any(
    feature = "hmac",
    feature = "rsa",
    feature = "ecdsa",
    feature = "ml-dsa"
))]
/// Bind a key from a key family (e.g. any RSA key) to one algorithm (e.g. RS256).
pub(crate) trait FromFamilyKey<K>: Sized {
    /// Whether this algorithm can use the key.
    fn accepts(key: &K) -> bool;

    /// Convert the key, returning `None` if this algorithm can't use it.
    fn from_family_key(key: K) -> Option<Self>;
}

/// The public JWK of one signing key, chosen by its algorithm family.
///
/// Symmetric families (HMAC) have no public half, so they fail rather than
/// return their secret. Asymmetric families serialize their public key.
#[cfg(any(
    feature = "hmac",
    feature = "rsa",
    feature = "ecdsa",
    feature = "ml-dsa"
))]
macro_rules! signing_public_jwk {
    (HMac, $key:ident) => {{
        let _ = $key;
        Err(JsonWebKeyError::NoPublicKey)
    }};
    ($family:ident, $key:ident) => {
        crate::key::SerializePublicJWK::to_public_jwk($key)
    };
}

/// Sign without a source of randomness.
#[cfg(any(
    feature = "hmac",
    feature = "rsa",
    feature = "ecdsa",
    feature = "ml-dsa"
))]
macro_rules! sign_token {
    (deterministic, $key:ident, $header:ident, $payload:ident) => {
        TokenSigner::<SignatureBytes>::try_sign_token($key, $header, $payload)
    };
    (randomized, $key:ident, $header:ident, $payload:ident) => {{
        let _ = ($key, $header, $payload);
        Err(signature::Error::new())
    }};
}

/// Sign when a source of randomness is available.
#[cfg(all(
    feature = "rand",
    any(
        feature = "hmac",
        feature = "rsa",
        feature = "ecdsa",
        feature = "ml-dsa"
    )
))]
macro_rules! sign_token_with_rng {
    (deterministic, $key:ident, $header:ident, $payload:ident, $rng:ident) => {
        TokenSigner::<SignatureBytes>::try_sign_token($key, $header, $payload)
    };
    (randomized, $key:ident, $header:ident, $payload:ident, $rng:ident) => {
        RandomizedTokenSigner::<SignatureBytes>::try_sign_token($key, $header, $payload, $rng)
    };
}

macro_rules! web_keys {
    (
        families {$(
            $family:ident {
                doc: $family_doc:literal,
                cfg: $family_cfg:meta,
                kty: $kty:literal,
                key_type: $key_type:ident,
                private: $private:ty,
                public: $public:ty,
                public_key: |$private_key:ident| $to_public:expr,
            }
        )*}
        algorithms {$(
            $alg:ident {
                doc: $alg_doc:literal,
                cfg: $alg_cfg:meta,
                name: $name:literal,
                family: $alg_family:ident,
                signing: $signing:ty,
                verifying: $verifying:ty,
                sign: $sign:ident,
            }
        )*}
    ) => {
        /// A concrete key type that can be used to deserialize from a JWK
        #[derive(Debug, Clone, Deserialize, Serialize)]
        #[non_exhaustive]
        #[serde(tag = "kty")]
        pub enum PrivateWebKey {
            $(
                #[cfg($family_cfg)]
                #[doc = $family_doc]
                #[serde(rename = $kty)]
                $family(#[serde(with = "self::serde_keys")] $private),
            )*

            #[cfg(feature = "ed25519")]
            /// EdDSA using Ed25519
            EdDSA,
        }

        $(
            #[cfg($family_cfg)]
            impl From<$private> for PrivateWebKey {
                fn from(key: $private) -> Self {
                    Self::$family(key)
                }
            }
        )*

        impl DynJwkKeyType for PrivateWebKey {
            fn key_type(&self) -> KeyType {
                match self {
                    $(
                        #[cfg($family_cfg)]
                        Self::$family(_) => KeyType::$key_type,
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl SerializeJWK for PrivateWebKey {
            fn parameters(&self) -> Parameters {
                #[allow(unused_mut)]
                let mut parameters: Parameters = match self {
                    $(
                        #[cfg($family_cfg)]
                        Self::$family(key) => key.parameters(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                };

                #[allow(unreachable_code)]
                {
                    parameters.insert("kty", self.key_type());
                    parameters
                }
            }
        }

        impl DeserializeJWK for PrivateWebKey {
            fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
                let kty = parameters.get("kty").cloned();
                match kty.as_ref().and_then(|k| k.as_str()) {
                    $(
                        #[cfg($family_cfg)]
                        Some($kty) => Ok(Self::$family(<$private>::build(parameters)?)),
                    )*
                    _ => Err(JsonWebKeyError::UnsupportedKeyType(
                        kty.as_ref()
                            .and_then(|k| k.as_str())
                            .ok_or(JsonWebKeyError::MissingParameter("kty"))?
                            .into(),
                    )),
                }
            }
        }

        /// A concrete public key type that can be used to deserialize from a JWK
        #[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
        #[non_exhaustive]
        #[serde(tag = "kty")]
        pub enum PublicWebKey {
            $(
                #[cfg($family_cfg)]
                #[doc = $family_doc]
                #[serde(rename = $kty)]
                $family(#[serde(with = "self::serde_keys")] $public),
            )*

            #[cfg(feature = "ed25519")]
            /// EdDSA using Ed25519
            EdDSA,
        }

        $(
            #[cfg($family_cfg)]
            impl From<$public> for PublicWebKey {
                fn from(key: $public) -> Self {
                    Self::$family(key)
                }
            }
        )*

        impl DynJwkKeyType for PublicWebKey {
            fn key_type(&self) -> KeyType {
                match self {
                    $(
                        #[cfg($family_cfg)]
                        Self::$family(_) => KeyType::$key_type,
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl SerializeJWK for PublicWebKey {
            fn parameters(&self) -> Parameters {
                #[allow(unused_mut)]
                let mut parameters: Parameters = match self {
                    $(
                        #[cfg($family_cfg)]
                        Self::$family(key) => key.parameters(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                };

                #[allow(unreachable_code)]
                {
                    parameters.insert("kty", self.key_type());
                    parameters
                }
            }
        }

        impl DeserializeJWK for PublicWebKey {
            fn build(parameters: Parameters) -> Result<Self, JsonWebKeyError> {
                let kty = parameters.get("kty").cloned();
                match kty.as_ref().and_then(|k| k.as_str()) {
                    $(
                        #[cfg($family_cfg)]
                        Some($kty) => Ok(Self::$family(<$public>::build(parameters)?)),
                    )*
                    _ => Err(JsonWebKeyError::UnsupportedKeyType(
                        kty.as_ref()
                            .and_then(|k| k.as_str())
                            .ok_or(JsonWebKeyError::MissingParameter("kty"))?
                            .into(),
                    )),
                }
            }
        }

        impl PrivateWebKey {
            /// The public half of this key.
            ///
            /// Symmetric keys have no public half, so this fails for them with
            /// [`JsonWebKeyError::NoPublicKey`] rather than returning the secret.
            pub fn public_key(&self) -> Result<PublicWebKey, JsonWebKeyError> {
                match self {
                    $(
                        #[cfg($family_cfg)]
                        Self::$family($private_key) => ($to_public).map(PublicWebKey::$family),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => Ok(PublicWebKey::EdDSA),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl IntoSigningKey for PrivateWebKey {
            type Key = SigningWebKey;

            fn supports_algorithm(&self, algorithm: AlgorithmIdentifier) -> bool {
                match (self, algorithm) {
                    $(
                        #[cfg($alg_cfg)]
                        (Self::$alg_family(key), AlgorithmIdentifier::$alg) => {
                            <$signing as FromFamilyKey<_>>::accepts(key)
                        }
                    )*
                    #[cfg(feature = "ed25519")]
                    (Self::EdDSA, AlgorithmIdentifier::EdDSA) => true,
                    _ => false,
                }
            }

            fn into_signing_key(
                self,
                algorithm: AlgorithmIdentifier,
            ) -> Result<Self::Key, UnsupportedAlgorithmError> {
                match (self, algorithm) {
                    $(
                        #[cfg($alg_cfg)]
                        (Self::$alg_family(key), AlgorithmIdentifier::$alg) => {
                            <$signing as FromFamilyKey<_>>::from_family_key(key)
                                .map(SigningWebKey::$alg)
                                .ok_or(UnsupportedAlgorithmError(algorithm))
                        }
                    )*
                    #[allow(unreachable_patterns)]
                    (_, algorithm) => Err(UnsupportedAlgorithmError(algorithm)),
                }
            }
        }

        impl IntoVerifyingKey for PublicWebKey {
            type Key = VerifyingWebKey;

            fn supports_algorithm(&self, algorithm: AlgorithmIdentifier) -> bool {
                match (self, algorithm) {
                    $(
                        #[cfg($alg_cfg)]
                        (Self::$alg_family(key), AlgorithmIdentifier::$alg) => {
                            <$verifying as FromFamilyKey<_>>::accepts(key)
                        }
                    )*
                    #[cfg(feature = "ed25519")]
                    (Self::EdDSA, AlgorithmIdentifier::EdDSA) => true,
                    _ => false,
                }
            }

            fn into_verifying_key(
                self,
                algorithm: AlgorithmIdentifier,
            ) -> Result<Self::Key, UnsupportedAlgorithmError> {
                match (self, algorithm) {
                    $(
                        #[cfg($alg_cfg)]
                        (Self::$alg_family(key), AlgorithmIdentifier::$alg) => {
                            <$verifying as FromFamilyKey<_>>::from_family_key(key)
                                .map(VerifyingWebKey::$alg)
                                .ok_or(UnsupportedAlgorithmError(algorithm))
                        }
                    )*
                    #[allow(unreachable_patterns)]
                    (_, algorithm) => Err(UnsupportedAlgorithmError(algorithm)),
                }
            }
        }

        /// A concrete key type that can be used to sign JWTs
        #[derive(Debug, Clone, Serialize)]
        #[non_exhaustive]
        #[serde(tag = "alg")]
        pub enum SigningWebKey {
            $(
                #[cfg($alg_cfg)]
                #[doc = $alg_doc]
                #[serde(rename = $name)]
                $alg(#[serde(with = "self::serde_sigs")] $signing),
            )*

            #[cfg(feature = "ed25519")]
            /// EdDSA using Ed25519
            EdDSA,

            #[cfg(feature = "none")]
            #[serde(rename = "none")]
            /// No signature
            None,
        }

        $(
            #[cfg($alg_cfg)]
            impl From<$signing> for SigningWebKey {
                fn from(key: $signing) -> Self {
                    Self::$alg(key)
                }
            }
        )*

        impl TryFrom<SigningWebKey> for PrivateWebKey {
            type Error = JsonWebKeyError;

            fn try_from(value: SigningWebKey) -> Result<Self, Self::Error> {
                match value {
                    $(
                        #[cfg($alg_cfg)]
                        SigningWebKey::$alg(key) => Ok(key.into()),
                    )*
                    #[cfg(feature = "ed25519")]
                    SigningWebKey::EdDSA => Ok(PrivateWebKey::EdDSA),
                    #[cfg(feature = "none")]
                    SigningWebKey::None => Err(JsonWebKeyError::UnsupportedAlgorithm(
                        AlgorithmIdentifier::None,
                    )),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl DynJsonWebAlgorithm for SigningWebKey {
            fn identifier(&self) -> AlgorithmIdentifier {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(_) => AlgorithmIdentifier::$alg,
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => AlgorithmIdentifier::EdDSA,
                    #[cfg(feature = "none")]
                    Self::None => AlgorithmIdentifier::None,
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl DynJwkKeyType for SigningWebKey {
            fn key_type(&self) -> KeyType {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => key.key_type(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.key_type(),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl SerializeJWK for SigningWebKey {
            fn parameters(&self) -> Parameters {
                #[allow(unused_mut)]
                let mut parameters: Parameters = match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => key.parameters(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.parameters(),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                };

                #[allow(unreachable_code)]
                {
                    parameters.insert("alg", self.identifier());
                    parameters.insert("kty", self.key_type());
                    parameters
                }
            }
        }

        /// A concrete key type that can be used to verify JWTs
        #[derive(Debug, Clone, Deserialize, Serialize)]
        #[non_exhaustive]
        #[serde(tag = "alg")]
        pub enum VerifyingWebKey {
            $(
                #[cfg($alg_cfg)]
                #[doc = $alg_doc]
                #[serde(rename = $name)]
                $alg(#[serde(with = "self::serde_sigs")] $verifying),
            )*

            #[cfg(feature = "ed25519")]
            /// EdDSA using Ed25519
            EdDSA,

            #[cfg(feature = "none")]
            #[serde(rename = "none")]
            /// No signature
            None,
        }

        $(
            #[cfg($alg_cfg)]
            impl From<$verifying> for VerifyingWebKey {
                fn from(key: $verifying) -> Self {
                    Self::$alg(key)
                }
            }
        )*

        impl TryFrom<VerifyingWebKey> for PublicWebKey {
            type Error = JsonWebKeyError;

            fn try_from(value: VerifyingWebKey) -> Result<Self, Self::Error> {
                match value {
                    $(
                        #[cfg($alg_cfg)]
                        VerifyingWebKey::$alg(key) => Ok(key.into()),
                    )*
                    #[cfg(feature = "ed25519")]
                    VerifyingWebKey::EdDSA => Ok(PublicWebKey::EdDSA),
                    #[cfg(feature = "none")]
                    VerifyingWebKey::None => Err(JsonWebKeyError::UnsupportedAlgorithm(
                        AlgorithmIdentifier::None,
                    )),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl DynJsonWebAlgorithm for VerifyingWebKey {
            fn identifier(&self) -> AlgorithmIdentifier {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(_) => AlgorithmIdentifier::$alg,
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => AlgorithmIdentifier::EdDSA,
                    #[cfg(feature = "none")]
                    Self::None => AlgorithmIdentifier::None,
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl DynJwkKeyType for VerifyingWebKey {
            fn key_type(&self) -> KeyType {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => key.key_type(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.key_type(),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl SerializeJWK for VerifyingWebKey {
            fn parameters(&self) -> Parameters {
                #[allow(unused_mut)]
                let mut parameters: Parameters = match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => key.parameters(),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.parameters(),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                };

                #[allow(unreachable_code)]
                {
                    parameters.insert("alg", self.identifier());
                    parameters.insert("kty", self.key_type());
                    parameters
                }
            }
        }

        impl Keypair for SigningWebKey {
            type VerifyingKey = VerifyingWebKey;

            fn verifying_key(&self) -> Self::VerifyingKey {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => VerifyingWebKey::$alg(Keypair::verifying_key(key)),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => VerifyingWebKey::None,
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl TokenSigner<SignatureBytes> for SigningWebKey {
            fn public_jwk(&self) -> Result<JsonWebKey, JsonWebKeyError> {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => signing_public_jwk!($alg_family, key),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => Err(JsonWebKeyError::NoPublicKey),
                    #[cfg(feature = "none")]
                    Self::None => Err(JsonWebKeyError::NoPublicKey),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }

            #[allow(unused_variables)]
            fn try_sign_token(
                &self,
                header: &str,
                payload: &str,
            ) -> Result<SignatureBytes, signature::Error> {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => sign_token!($sign, key, header, payload),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.try_sign_token(header, payload),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        #[cfg(feature = "rand")]
        impl RandomizedTokenSigner<SignatureBytes> for SigningWebKey {
            fn public_jwk(&self) -> Result<JsonWebKey, JsonWebKeyError> {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => signing_public_jwk!($alg_family, key),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => Err(JsonWebKeyError::NoPublicKey),
                    #[cfg(feature = "none")]
                    Self::None => Err(JsonWebKeyError::NoPublicKey),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }

            #[allow(unused_variables)]
            fn try_sign_token(
                &self,
                header: &str,
                payload: &str,
                rng: &mut impl rand_core::TryCryptoRng,
            ) -> Result<SignatureBytes, signature::Error> {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => sign_token_with_rng!($sign, key, header, payload, rng),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.try_sign_token(header, payload),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }

        impl TokenVerifier for VerifyingWebKey {
            #[allow(unused_variables)]
            fn verify_token(
                &self,
                header: &[u8],
                payload: &[u8],
                signature: &[u8],
            ) -> Result<SignatureBytes, signature::Error> {
                match self {
                    $(
                        #[cfg($alg_cfg)]
                        Self::$alg(key) => key.verify_token(header, payload, signature),
                    )*
                    #[cfg(feature = "ed25519")]
                    Self::EdDSA => unimplemented!("EdDSA is not supported"),
                    #[cfg(feature = "none")]
                    Self::None => NoneAlgorithm.verify_token(header, payload, signature),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                }
            }
        }
    };
}

#[cfg(any(
    feature = "hmac",
    feature = "rsa",
    feature = "ecdsa",
    feature = "ml-dsa"
))]
mod serde_keys {
    use serde::{Serialize as _, de};

    use crate::key::{DeserializeJWK, Parameters, SerializeJWK};

    pub(super) fn serialize<S, T>(key: &T, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: SerializeJWK,
        S: serde::Serializer,
    {
        key.parameters().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        T: DeserializeJWK,
        D: de::Deserializer<'de>,
    {
        let parameters: Parameters = de::Deserialize::deserialize(deserializer)?;
        T::build(parameters).map_err(de::Error::custom)
    }
}

/// Serde helpers for keys in enums which are tagged by `alg`.
#[cfg(any(
    feature = "hmac",
    feature = "rsa",
    feature = "ecdsa",
    feature = "ml-dsa"
))]
mod serde_sigs {
    use serde::{Serialize as _, de};

    use crate::algorithms::JsonWebAlgorithm;
    use crate::key::{DeserializeJWK, Parameters, SerializeJWK};

    pub(super) fn serialize<S, T>(key: &T, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: SerializeJWK,
        S: serde::Serializer,
    {
        let mut parameters = key.parameters();
        // Some keys (AKP) have their own `alg` member, which the enum tag already writes.
        parameters.remove("alg");
        parameters.insert("kty", key.key_type());
        parameters.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        T: DeserializeJWK + JsonWebAlgorithm,
        D: de::Deserializer<'de>,
    {
        let mut parameters: Parameters = de::Deserialize::deserialize(deserializer)?;
        // Serde consumes `alg` as the enum tag, but some keys require it.
        parameters.insert("alg", T::IDENTIFIER);
        T::build(parameters).map_err(de::Error::custom)
    }
}

web_keys! {
    families {
        HMac {
            doc: "Symmetric key for HMAC",
            cfg: feature = "hmac",
            kty: "oct",
            key_type: Octet,
            private: crate::algorithms::hmac::HmacKey,
            public: crate::algorithms::hmac::HmacKey,
            public_key: |_key| Err(JsonWebKeyError::NoPublicKey),
        }
        Rsa {
            doc: "RSA Key",
            cfg: feature = "rsa",
            kty: "RSA",
            key_type: Rsa,
            private: rsa::PrivateKey,
            public: rsa::PublicKey,
            public_key: |key| Ok(key.to_public_key()),
        }
        EcDsa {
            doc: "ECDSA Key",
            cfg: feature = "ecdsa",
            kty: "EC",
            key_type: EllipticCurve,
            private: crate::algorithms::ecdsa::SigningKey,
            public: crate::algorithms::ecdsa::VerifyingKey,
            public_key: |key| Ok(key.verifying_key()),
        }
        MlDsa {
            doc: "ML-DSA Key",
            cfg: feature = "ml-dsa",
            kty: "AKP",
            key_type: AlgorithmKeyPair,
            private: crate::algorithms::ml_dsa::SigningKey,
            public: crate::algorithms::ml_dsa::VerifyingKey,
            public_key: |key| Ok(key.verifying_key()),
        }
    }
    algorithms {
        HS256 {
            doc: "Hash-based Message Authentication Code using SHA-256",
            cfg: feature = "hmac",
            name: "HS256",
            family: HMac,
            signing: crate::algorithms::hmac::Hmac<sha2::Sha256>,
            verifying: crate::algorithms::hmac::Hmac<sha2::Sha256>,
            sign: deterministic,
        }
        HS384 {
            doc: "Hash-based Message Authentication Code using SHA-384",
            cfg: feature = "hmac",
            name: "HS384",
            family: HMac,
            signing: crate::algorithms::hmac::Hmac<sha2::Sha384>,
            verifying: crate::algorithms::hmac::Hmac<sha2::Sha384>,
            sign: deterministic,
        }
        HS512 {
            doc: "Hash-based Message Authentication Code using SHA-512",
            cfg: feature = "hmac",
            name: "HS512",
            family: HMac,
            signing: crate::algorithms::hmac::Hmac<sha2::Sha512>,
            verifying: crate::algorithms::hmac::Hmac<sha2::Sha512>,
            sign: deterministic,
        }
        RS256 {
            doc: "RSA PKCS#1 v1.5 signature using SHA-256",
            cfg: feature = "rsa",
            name: "RS256",
            family: Rsa,
            signing: rsa::pkcs1v15::SigningKey<sha2::Sha256>,
            verifying: rsa::pkcs1v15::VerifyingKey<sha2::Sha256>,
            sign: deterministic,
        }
        RS384 {
            doc: "RSA PKCS#1 v1.5 signature using SHA-384",
            cfg: feature = "rsa",
            name: "RS384",
            family: Rsa,
            signing: rsa::pkcs1v15::SigningKey<sha2::Sha384>,
            verifying: rsa::pkcs1v15::VerifyingKey<sha2::Sha384>,
            sign: deterministic,
        }
        RS512 {
            doc: "RSA PKCS#1 v1.5 signature using SHA-512",
            cfg: feature = "rsa",
            name: "RS512",
            family: Rsa,
            signing: rsa::pkcs1v15::SigningKey<sha2::Sha512>,
            verifying: rsa::pkcs1v15::VerifyingKey<sha2::Sha512>,
            sign: deterministic,
        }
        ES256 {
            doc: "ECDSA using P-256 and SHA-256",
            cfg: all(feature = "ecdsa", feature = "p256"),
            name: "ES256",
            family: EcDsa,
            signing: ::ecdsa::SigningKey<p256::NistP256>,
            verifying: ::ecdsa::VerifyingKey<p256::NistP256>,
            sign: deterministic,
        }
        ES384 {
            doc: "ECDSA using P-384 and SHA-384",
            cfg: all(feature = "ecdsa", feature = "p384"),
            name: "ES384",
            family: EcDsa,
            signing: ::ecdsa::SigningKey<p384::NistP384>,
            verifying: ::ecdsa::VerifyingKey<p384::NistP384>,
            sign: deterministic,
        }
        ES512 {
            doc: "ECDSA using P-521 and SHA-512",
            cfg: all(feature = "ecdsa", feature = "p521"),
            name: "ES512",
            family: EcDsa,
            signing: ::ecdsa::SigningKey<p521::NistP521>,
            verifying: ::ecdsa::VerifyingKey<p521::NistP521>,
            sign: deterministic,
        }
        PS256 {
            doc: "RSASSA-PSS using SHA-256 and MGF1 with SHA-256",
            cfg: feature = "pss",
            name: "PS256",
            family: Rsa,
            signing: rsa::pss::SigningKey<sha2::Sha256>,
            verifying: rsa::pss::VerifyingKey<sha2::Sha256>,
            sign: randomized,
        }
        PS384 {
            doc: "RSASSA-PSS using SHA-384 and MGF1 with SHA-384",
            cfg: feature = "pss",
            name: "PS384",
            family: Rsa,
            signing: rsa::pss::SigningKey<sha2::Sha384>,
            verifying: rsa::pss::VerifyingKey<sha2::Sha384>,
            sign: randomized,
        }
        PS512 {
            doc: "RSASSA-PSS using SHA-512 and MGF1 with SHA-512",
            cfg: feature = "pss",
            name: "PS512",
            family: Rsa,
            signing: rsa::pss::SigningKey<sha2::Sha512>,
            verifying: rsa::pss::VerifyingKey<sha2::Sha512>,
            sign: randomized,
        }
        MlDsa44 {
            doc: "ML-DSA-44",
            cfg: feature = "ml-dsa",
            name: "ML-DSA-44",
            family: MlDsa,
            signing: ::ml_dsa::SigningKey<::ml_dsa::MlDsa44>,
            verifying: ::ml_dsa::VerifyingKey<::ml_dsa::MlDsa44>,
            sign: deterministic,
        }
        MlDsa65 {
            doc: "ML-DSA-65",
            cfg: feature = "ml-dsa",
            name: "ML-DSA-65",
            family: MlDsa,
            signing: ::ml_dsa::SigningKey<::ml_dsa::MlDsa65>,
            verifying: ::ml_dsa::VerifyingKey<::ml_dsa::MlDsa65>,
            sign: deterministic,
        }
        MlDsa87 {
            doc: "ML-DSA-87",
            cfg: feature = "ml-dsa",
            name: "ML-DSA-87",
            family: MlDsa,
            signing: ::ml_dsa::SigningKey<::ml_dsa::MlDsa87>,
            verifying: ::ml_dsa::VerifyingKey<::ml_dsa::MlDsa87>,
            sign: deterministic,
        }
    }
}

#[cfg(all(test, feature = "rsa"))]
mod tests {
    use super::*;

    #[test]
    fn rsa_public_web_key_serde() {
        use rsa::Generate;

        let key = PublicWebKey::from(rsa::PrivateKey::generate().to_public_key());

        let rendered = serde_json::to_string(&key).unwrap();
        assert_eq!(
            rendered.matches("\"kty\"").count(),
            1,
            "expected exactly one kty field"
        );

        let value = serde_json::to_value(key).unwrap();
        let jwk = value.as_object().unwrap();
        assert!(jwk.contains_key("kty"), "expected kty field");
    }

    #[test]
    fn rsa_private_web_key_serde() {
        use rsa::Generate;

        let key = PrivateWebKey::from(rsa::PrivateKey::generate());

        let rendered = serde_json::to_string(&key).unwrap();
        assert_eq!(
            rendered.matches("\"kty\"").count(),
            1,
            "expected exactly one kty field"
        );

        let value = serde_json::to_value(key).unwrap();
        let jwk = value.as_object().unwrap();
        assert!(jwk.contains_key("kty"), "expected kty field");
    }
}
