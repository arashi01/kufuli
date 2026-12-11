/*
 * Copyright (c) 2026 Ali Rashid.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package kufuli

import scala.annotation.implicitNotFound

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

// One capability per family. A platform's source set provides the instances its back end serves, so
// an instance's presence is that platform's capability and its absence a compile error naming it.
// Every method is `private[kufuli]`: a consumer can name and pass an instance but reaches the
// primitive only through the operations, where kufuli's invariants live. Keys reach a back end as
// their handles - `PublicHandle`, `PrivateHandle`, `SecretHandle` - each platform's own key objects.

@implicitNotFound("this kufuli back end provides no CSPRNG")
trait Random:
  private[kufuli] def fill(dst: Slice[Write]): Unit
object Random extends RandomPlatform:
  extension (r: Random.type)
    /** Fresh random bytes from the given source: the back end's CSPRNG unless a test supplies one. */
    def bytes(n: Int)(using source: Random): boilerplate.Bytes =
      val a = new Array[Byte](n)
      source.fill(Slice.of(a))
      boilerplate.Bytes(a)
    def fill(dst: Slice[Write])(using source: Random): Unit = source.fill(dst)

  /** A source over a function a test supplies. */
  def of(f: Slice[Write] => Unit): Random = new Random:
    private[kufuli] def fill(dst: Slice[Write]): Unit = f(dst)
end Random

@implicitNotFound("${D} is not provided by this kufuli back end")
trait Hashing[D <: HashAlgorithm]:
  private[kufuli] def digest(data: Slice[Read]): Array[Byte]
  private[kufuli] def hasher(): Hasher[D]
object Hashing extends HashingPlatform

/** An incremental hash: `update` as data arrives; `digest` snapshots without consuming, the TLS
  * transcript's shape; `close` frees what the back end holds, which collection frees otherwise.
  */
trait Hasher[D <: HashAlgorithm] extends AutoCloseable:
  def update(data: Slice[Read]): Unit
  def digest: Digest[D]

@implicitNotFound("HMAC over ${H} is not provided by this kufuli back end")
trait MAC[H <: HashAlgorithm]:
  private[kufuli] def tag(key: SecretHandle, data: Slice[Read]): Array[Byte]
object MAC extends MacPlatform

@implicitNotFound("${A} is not provided by this kufuli back end")
trait AEAD[A <: AeadAlgorithm]:
  /** Seals `plaintext` into `dst`, which holds exactly its length and the tag: the back end writes
    * the ciphertext where the caller's `Bytes.fill` keeps it, with no copy of its own.
    */
  private[kufuli] def encrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], plaintext: Slice[Read], dst: Slice[Write]): Unit
  private[kufuli] def decrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], ciphertext: Slice[Read]): Option[Array[Byte]]

  /** The record tier's engine: one prepared context for the key. */
  private[kufuli] def engine(key: SecretHandle): Cipher.Engine
object AEAD extends AeadPlatform:
  /** Every AEAD kufuli serves has a 16-byte tag. */
  private[kufuli] val tagLength = 16

/** QUIC header protection (RFC 9001 5.4) under a key of the packet AEAD's algorithm, the "quic hp"
  * key: AES-ECB of the 16-byte sample for the AES suites; for ChaCha20-Poly1305, the ChaCha20
  * keystream at the sample's counter (its first 4 bytes, little-endian) and nonce (its last 12).
  */
@implicitNotFound("QUIC header protection for ${A} is not provided by this kufuli back end")
trait HeaderProtection[A <: AeadAlgorithm]:
  /** The platform's prepared context for one key: its key schedule made once. */
  private[kufuli] def engine(key: SecretHandle): HeaderProtector.Engine
object HeaderProtection extends HeaderProtectionPlatform

@implicitNotFound("key generation and encodings for ${A} are not provided by this kufuli back end")
// `KeysOffload` and `KDFOffload` are each platform's: on Node they carry node:crypto's asynchronous forms, through which
// the effect tier runs work that holds a thread; on the JVM and Native they are empty.
trait Keys[A <: Algorithm] extends KeysOffload:
  /** `bits` is a modulus size for RSA and ignored elsewhere. */
  private[kufuli] def generate(bits: Int): (PublicHandle, PrivateHandle)
  private[kufuli] def publicOf(spki: Slice[Read]): Either[Refused.type, PublicHandle]
  private[kufuli] def privateOf(pkcs8: Slice[Read]): Either[Refused.type, PrivateHandle]
  private[kufuli] def spki(key: PublicHandle): Array[Byte]
  private[kufuli] def pkcs8(key: PrivateHandle): Option[Array[Byte]]
object Keys extends KeysPlatform

/** The bare-octets encoding some families define for public keys (RFC 8032, 7748; FIPS 203, 204). */
@implicitNotFound("a raw public-key encoding for ${A} is not provided by this kufuli back end")
trait RawKeys[A <: Algorithm]:
  private[kufuli] def publicRaw(raw: Slice[Read]): Either[Refused.type, PublicHandle]
  private[kufuli] def raw(key: PublicHandle): Array[Byte]
object RawKeys extends RawKeysPlatform:
  /** A curve's raw public key is its SEC 1 point (2.3.3), read through the curve's
    * SubjectPublicKeyInfo door so one rule holds at both - a compressed point expanded (2.3.4)
    * where the back end reads only the uncompressed form - and written uncompressed, as every
    * platform's SPKI is.
    */
  given curve: [C <: Curve] => (spec: CurveSpec[C], keys: Keys[C]) => RawKeys[C] = new RawKeys[C]:
    private[kufuli] def publicRaw(raw: Slice[Read]): Either[Refused.type, PublicHandle] = keys.publicOf(Slice.of(DER.curveSpki(spec.oid, raw)))
    private[kufuli] def raw(key: PublicHandle): Array[Byte] =
      DER.spkiBits(Slice.of(keys.spki(key))).map(_.toArray).getOrElse(throw IllegalStateException("a back end's SPKI")) // scalafix:ok DisableSyntax.throw; the back end wrote it, so one that does not read is a defect

/** The public key of a private key, where the back end derives it. */
@implicitNotFound("deriving a public key from a private key of ${A} is not provided by this kufuli back end")
trait DerivesPublic[A <: Algorithm]:
  private[kufuli] def publicOf(key: PrivateHandle): PublicHandle
object DerivesPublic extends DerivesPublicPlatform

@implicitNotFound("signing with ${A} is not provided by this kufuli back end")
trait Signing[A <: SignatureAlgorithm]:
  private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[A]): Array[Byte]
  private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[A]): Boolean
object Signing extends SigningPlatform

@implicitNotFound("key agreement over ${A} is not provided by this kufuli back end")
trait Agreement[A <: AgreementAlgorithm]:
  private[kufuli] def agree(key: PrivateHandle, peer: PublicHandle): Array[Byte]
object Agreement extends AgreementPlatform

@implicitNotFound("${K} is not provided by this kufuli back end")
trait KEM[K <: KemAlgorithm]:
  /** The shared secret, then the ciphertext. */
  private[kufuli] def encapsulate(key: PublicHandle): (Array[Byte], Array[Byte])
  private[kufuli] def decapsulate(key: PrivateHandle, ciphertext: Slice[Read]): Array[Byte]
object KEM extends KemPlatform

@implicitNotFound("HKDF and PBKDF2 are not provided by this kufuli back end")
trait KDF extends KDFOffload:
  private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte]
  private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte]
  private[kufuli] def pbkdf2(
    hash: HashSpec[? <: SHA2 | SHA1],
    password: Slice[Read],
    salt: Slice[Read],
    iterations: Int,
    length: Int): Array[Byte]
object KDF extends KdfPlatform

@implicitNotFound("key wrapping with ${W} is not provided by this kufuli back end")
trait Wrap[W <: WrapAlgorithm]:
  private[kufuli] def wrapKey(kek: SecretHandle, target: SecretHandle): Array[Byte]
  private[kufuli] def wrap(kek: SecretHandle, target: Slice[Read]): Array[Byte]
  private[kufuli] def unwrap(kek: SecretHandle, wrapped: Slice[Read]): Option[Array[Byte]]
object Wrap extends WrapPlatform

/** A value this call had already established is unusable: an anomaly, raised, never a wrong
  * success.
  */
private[kufuli] def demand[E, A](result: Either[E, A]): A = result match
  case Right(a) => a
  case Left(_)  => throw IllegalStateException("a value this call had already established is unusable") // scalafix:ok
