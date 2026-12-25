The "x5t#S256" (X.509 certificate SHA-256 thumbprint) Header Parameter is a
base64url-encoded SHA-256 thumbprint (a.k.a. digest) of the DER encoding of the
X.509 certificate ([RFC 5280][RFC5280]) corresponding to the key used to digitally sign
the JWS. Note that certificate thumbprints are also sometimes known as
certificate fingerprints. Use of this Header Parameter is OPTIONAL.

This value is set explicitly. It is not derived from the signing key, because
the certificate is needed to compute it, and the key alone does not provide it.

[RFC5280]: https://tools.ietf.org/html/rfc5280
