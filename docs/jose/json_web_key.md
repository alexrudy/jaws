The "jwk" (JSON Web Key) Header Parameter is the public key that
corresponds to the key used to digitally sign the JWS.  This key is
represented as a JSON Web Key [JWK][].  Use of this Header Parameter is
OPTIONAL.

[JWK]: https://tools.ietf.org/html/rfc7517

Symmetric algorithms such as HMAC have no public key, because their key is the secret. Deriving this field from such a key fails when the token is signed, so the secret is never published. Either omit the field or set it explicitly.
