# kufuli

Cryptography for Scala 3 over each platform's own engine: JCA on the JVM (JDK 25+), `node:crypto`
on Node.js, and aws-lc on Scala Native. One API on every platform; a capability a platform lacks is
a compile error naming it.

> **Status:** pre-release and under active development. The API is not yet stable.

Keys are the back end's own key objects, typed by their algorithm, so an AEAD key cannot sign and a
P-256 key cannot verify a P-384 signature. Failures that depend on data are typed values; misuse of
a key after it is destroyed is an exception.

## Adding it to a build

```scala
libraryDependencies += "africa.shuwari" %%% "kufuli" % "<version>"
```

| Artifact          | Holds                                                                    |
| ----------------- | ------------------------------------------------------------------------ |
| `kufuli`          | Every primitive and the recipes, as direct (synchronous) operations.     |
| `kufuli-effect`   | The same operations returning `boilerplate.effect.Eff`, on cats-effect.  |
| `kufuli-jose`     | JWT and JWS, JWK sets, and COSE key import.                              |
| `kufuli-password` | Argon2id password hashing in the PHC string format.                      |
| `kufuli-x509`     | Certificate path validation and stapled-OCSP verification.               |

The Scala Native artifacts link aws-lc, and `kufuli-password` libargon2, provisioned with sbt-snx.

## Sealing data at rest

A sealed box draws its nonce and authenticates the caller's identity for the record with it:

```scala
import boilerplate.Slice
import kufuli.*

val aad = Slice.of("user-42".getBytes)
val key = AES256GCM.generate()             // SecretKey.of(AES256GCM)(raw) reads a stored key
val box = key.seal(Slice.of(accountNumber), aad)
val plain = key.open(box, aad)             // Either[AuthFailed.type, Slice[Write]]
```

`box.toSlice` is the stored form, and `SealedBox.parse(AES256GCM)` reads it back. A `Keyring` seals
under its primary key and opens a box any key it holds sealed, so rotation is a value:

```scala
val ring = Keyring.of(KeyId(1) -> key2025).flatMap(_.rotated(KeyId(2) -> key2026))
```

## Signing and verifying

```scala
val pair = Ed25519.generate()
val sig = pair.privateKey.sign(Slice.of(message))
pair.publicKey.verify(Slice.of(message), sig)   // Either[SignatureRejected.type, Unit]
```

RSA names its size and its padding: `RSA.generate(RSA.bits(3072))`,
`key.sign(data, Scheme.RSAPSS(SHA256))`. Keys enter through doors named by the format in hand -
`PublicKey.parse(P256)(spki)`, `PublicKey.parse(Ed25519)(raw)`, `PrivateKey.parse(RSA)(pkcs8)`, and
`PrivateKey.of(Ed25519)(seed)` for a key a seed determines.

## Running in cats-effect

`import kufuli.effect.given` selects the effect form of every operation under the same name, with
its typed error in the channel and work that holds a thread on the blocking pool:

```scala
import kufuli.effect.given

for
  pair <- Ed25519.generate()
  sig  <- pair.privateKey.sign(Slice.of(message))
  _    <- pair.publicKey.verify(Slice.of(message), sig)   // Eff[SignatureRejected.type, Unit]
yield ()
```

## Issuing and checking JWTs

The `alg` fixes the key type, the audience and the algorithm allowlist are required, and a token
with no `exp` is refused unless the policy opts out by name. Nothing reads a clock: the instant comes
from the caller.

```scala
import kufuli.jose.*

val claims = JWT.Claims.empty.subject("user-1").audience("api").expiresIn(1.hour)
val policy = JWT.Policy("api", ES256, EdDSA)

for
  token <- JWT.sign(claims, ES256, "key-1", now)(p256.privateKey)
  who   <- JWT.verify(token.compact, jwks, policy, now)   // Eff[JWT.Rejected, JWT.Verified]
yield who
```

An HMAC key under its hash's length is refused for HS256, HS384 and HS512 (RFC 7518 3.2).

## Hashing passwords

Verification takes the current policy and says when a stored hash should be recomputed:

```scala
import kufuli.password.*

for
  stored  <- "correct horse battery staple".hash(Argon2Params.interactive)
  outcome <- "correct horse battery staple".verify(against = stored, policy = Argon2Params.default)
yield outcome match
  case PasswordCheck.Rejected              => // refuse the login
  case PasswordCheck.Verified(Some(newer)) => // accept, then rehash under `newer`
  case PasswordCheck.Verified(None)        => // accept
```

## Platform capabilities

| Capability                                                     | JVM | Node | Native |
| -------------------------------------------------------------- | :-: | :--: | :----: |
| AES-GCM, ChaCha20-Poly1305, HMAC, HKDF, PBKDF2, AES-KW/KWP     | yes | yes  |  yes   |
| SHA-2, SHA3-256                                                | yes | yes  |  yes   |
| Ed25519, X25519, ECDSA and ECDH on P-256/384/521, RSA          | yes | yes  |  yes   |
| ML-DSA-65, ML-KEM-768/1024                                     | yes | yes  |  yes   |
| A public key derived from its private key                      | no  | yes  |  yes   |
| XChaCha20-Poly1305, AES-256-GCM-SIV                            | no  |  no  |  yes   |
| Argon2id                                                       | yes | yes  |  yes   |

## Requirements

- Scala 3.9.
- JVM: JDK 25 or later.
- Node.js: 24.7 or later.
- Scala Native: 0.5.13 with a C toolchain.

## Licence

MIT. Third-party components vendored as git submodules under `vendor/` keep their licences and are
acknowledged in [`NOTICE`](NOTICE).
