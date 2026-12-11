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

// Algorithms are types - the tag in `SecretKey[AES256GCM]`, `Signature[Ed25519]` - and their co-named
// objects are the specs that carry each one's parameters, named by their defining standard: FIPS 202
// "SHA3-256" is `SHA3_256`, the underscore standing where the standard's hyphen separates two numbers.
//
// The marker traits are open; what closes the set is that every spec class and every capability
// method is kufuli's, so a tag a consumer declares has no operation at all.

trait Algorithm
trait SymmetricAlgorithm extends Algorithm
trait AeadAlgorithm extends SymmetricAlgorithm
trait MacAlgorithm extends SymmetricAlgorithm
trait WrapAlgorithm extends SymmetricAlgorithm
trait SignatureAlgorithm extends Algorithm
trait AgreementAlgorithm extends Algorithm
trait KemAlgorithm extends Algorithm
trait HashAlgorithm extends Algorithm

/** A short-Weierstrass curve: ECDSA and ECDH both run over it. */
trait Curve extends SignatureAlgorithm, AgreementAlgorithm

/** What an asymmetric algorithm object is to a key door: its OID in SPKI and PKCS#8, and the check
  * its raw public-key form takes before any back end sees it.
  */
abstract class KeyType[A <: Algorithm] private[kufuli] (private[kufuli] val oid: DER.Alg):
  private[kufuli] def refusal: InvalidKey = DER.refusal(oid)
  private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] = if raw.nonEmpty then Right(()) else Left(InvalidKey.Malformed)

  /** The check a PrivateKeyInfo of this family takes before a back end makes the key. */
  private[kufuli] def privateCheck(pkcs8: Slice[Read]): Either[InvalidKey, Unit] =
    val _ = pkcs8
    Right(())
object KeyType:
  /** The key type an AlgorithmIdentifier names, for a door that learns the family from the
    * encoding.
    */
  private[kufuli] def of(alg: DER.Alg): KeyType[?] = alg match
    case DER.Alg.Ed25519   => Ed25519
    case DER.Alg.X25519    => X25519
    case DER.Alg.P256      => P256
    case DER.Alg.P384      => P384
    case DER.Alg.P521      => P521
    case DER.Alg.Secp256k1 => Secp256k1
    case DER.Alg.RSA       => RSA
    case DER.Alg.MLDSA44   => MLDSA44
    case DER.Alg.MLDSA65   => MLDSA65
    case DER.Alg.MLDSA87   => MLDSA87
    case DER.Alg.MLKEM768  => MLKEM768
    case DER.Alg.MLKEM1024 => MLKEM1024

  /** Evidence a key type generates with no parameter: every type but RSA, whose size is always
    * named.
    */
  final class Unparameterised[A <: Algorithm] private[kufuli] ()
  object Unparameterised:
    given ed25519: Unparameterised[Ed25519] = new Unparameterised
    given x25519: Unparameterised[X25519] = new Unparameterised
    given curve: [C <: Curve] => Unparameterised[C] = new Unparameterised
    given mldsa44: Unparameterised[MLDSA44] = new Unparameterised
    given mldsa65: Unparameterised[MLDSA65] = new Unparameterised
    given mldsa87: Unparameterised[MLDSA87] = new Unparameterised
    given mlkem768: Unparameterised[MLKEM768] = new Unparameterised
    given mlkem1024: Unparameterised[MLKEM1024] = new Unparameterised

  /** Evidence a key type's private key is determined by a seed of `length` bytes: Ed25519's and
    * X25519's private key (RFC 8032, 7748) and ML-DSA's `xi` are 32 bytes, ML-KEM's `d || z` 64.
    */
  @implicitNotFound("${A} keys have no seed form: import one as PKCS#8 (PrivateKey.parse)")
  final class Seeded[A <: Algorithm] private[kufuli] (val length: Int)
  object Seeded:
    given ed25519: Seeded[Ed25519] = new Seeded(32)
    given x25519: Seeded[X25519] = new Seeded(32)
    given mldsa44: Seeded[MLDSA44] = new Seeded(32)
    given mldsa65: Seeded[MLDSA65] = new Seeded(32)
    given mldsa87: Seeded[MLDSA87] = new Seeded(32)
    given mlkem768: Seeded[MLKEM768] = new Seeded(64)
    given mlkem1024: Seeded[MLKEM1024] = new Seeded(64)

  extension [A <: Algorithm](t: KeyType[A])
    /** A fresh key pair from the back end's generator. */
    def generate()(using keys: Keys[A], u: Unparameterised[A]): KeyPair[A] =
      val _ = u
      KeyPair.held(keys.generate(0))
end KeyType

abstract class HashSpec[D <: HashAlgorithm] private[kufuli] (val length: Int, val name: String)
object HashSpec:
  given canEqual: CanEqual[HashSpec[?], HashSpec[?]] = CanEqual.derived
  extension [D <: HashAlgorithm](h: HashSpec[D])
    def digest(data: Slice[Read])(using hashing: Hashing[D]): Digest[D] = Digest.adopt(hashing.digest(data))

    /** An incremental hasher for data of any length; `close` it, or it is freed at collection. */
    def hasher()(using hashing: Hashing[D]): Hasher[D] = hashing.hasher()

sealed trait SHA1 extends HashAlgorithm

/** SHA-1: thumbprints, OATH and counterparty interop only; no signature, KDF or MAC position of a
  * recipe admits it.
  */
case object SHA1 extends HashSpec[SHA1](20, "SHA-1"), SHA1
sealed trait SHA256 extends HashAlgorithm
case object SHA256 extends HashSpec[SHA256](32, "SHA-256"), SHA256
sealed trait SHA384 extends HashAlgorithm
case object SHA384 extends HashSpec[SHA384](48, "SHA-384"), SHA384
sealed trait SHA512 extends HashAlgorithm
case object SHA512 extends HashSpec[SHA512](64, "SHA-512"), SHA512
sealed trait SHA3_256 extends HashAlgorithm
case object SHA3_256 extends HashSpec[SHA3_256](32, "SHA3-256"), SHA3_256

/** Keccak-256 with the original padding (Ethereum), not SHA3-256. */
sealed trait Keccak256 extends HashAlgorithm
case object Keccak256 extends HashSpec[Keccak256](32, "Keccak-256"), Keccak256

/** The hashes a signature scheme, an HMAC in a recipe or a KDF may name. */
type SHA2 = SHA256 | SHA384 | SHA512

/** Per-key AEAD usage limits, the forgery budget included (RFC 9001 6.6). */
final case class AeadLimits private (encryptions: Long, bytes: Long, decryptFailures: Long) derives CanEqual
object AeadLimits:
  /** Limits a deployment chooses; a limit that is not positive is a programmer error. */
  def of(encryptions: Long, bytes: Long, decryptFailures: Long): AeadLimits =
    require(encryptions > 0 && bytes > 0 && decryptFailures > 0, "AEAD limits must be positive")
    new AeadLimits(encryptions, bytes, decryptFailures)
  val default: AeadLimits = of(1L << 32, 1L << 50, 1L << 36)
  val chaCha: AeadLimits = of(1L << 62, 1L << 62, 1L << 36)

sealed abstract class AeadSpec[A <: AeadAlgorithm](val keyLength: Int, val nonceLength: Int, val tagLength: Int, val limits: AeadLimits)

sealed trait AES128GCM extends AeadAlgorithm
case object AES128GCM extends AeadSpec[AES128GCM](16, 12, 16, AeadLimits.default), AES128GCM
sealed trait AES256GCM extends AeadAlgorithm
case object AES256GCM extends AeadSpec[AES256GCM](32, 12, 16, AeadLimits.default), AES256GCM
sealed trait ChaCha20Poly1305 extends AeadAlgorithm
case object ChaCha20Poly1305 extends AeadSpec[ChaCha20Poly1305](32, 12, 16, AeadLimits.chaCha), ChaCha20Poly1305

/** 192-bit nonces: safe to draw at random for any realistic volume. */
sealed trait XChaCha20Poly1305 extends AeadAlgorithm
case object XChaCha20Poly1305 extends AeadSpec[XChaCha20Poly1305](32, 24, 16, AeadLimits.chaCha), XChaCha20Poly1305

/** Nonce-misuse resistant (RFC 8452). */
sealed trait AES256GCMSIV extends AeadAlgorithm
case object AES256GCMSIV extends AeadSpec[AES256GCMSIV](32, 12, 16, AeadLimits.default), AES256GCMSIV

object AeadSpec:
  extension [A <: AeadAlgorithm](spec: AeadSpec[A])
    /** A fresh key from the random source. */
    def generate()(using r: Random): SecretKey[A] =
      val a = new Array[Byte](spec.keyLength)
      r.fill(Slice.of(a))
      SecretKey.adopt(a)
  given aes128gcm: AeadSpec[AES128GCM] = AES128GCM
  given aes256gcm: AeadSpec[AES256GCM] = AES256GCM
  given chacha20poly1305: AeadSpec[ChaCha20Poly1305] = ChaCha20Poly1305
  given xchacha20poly1305: AeadSpec[XChaCha20Poly1305] = XChaCha20Poly1305
  given aes256gcmsiv: AeadSpec[AES256GCMSIV] = AES256GCMSIV
end AeadSpec

/** HMAC (RFC 2104) over hash `H`. */
sealed trait HMAC[H <: HashAlgorithm] extends MacAlgorithm
final class MacSpec[H <: HashAlgorithm] private[kufuli] (val hash: HashSpec[H]):
  // Any non-empty key, as RFC 2104 admits: counterparties fix webhook and OTP secrets shorter than the
  // hash (a 20-byte TOTP secret under SHA-256). A recipe that needs a floor states it - JOSE's HS*.
  private[kufuli] def admits(n: Int): Boolean = n >= 1
object MacSpec:
  extension [H <: HashAlgorithm](spec: MacSpec[H])
    /** A fresh key of the hash's length. */
    def generate()(using r: Random): SecretKey[HMAC[H]] =
      val a = new Array[Byte](spec.hash.length)
      r.fill(Slice.of(a))
      SecretKey.adopt(a)
object HMAC:
  def apply[H <: HashAlgorithm](hash: HashSpec[H]): MacSpec[H] = new MacSpec(hash)
  given spec: [H <: HashAlgorithm] => (h: HashSpec[H]) => MacSpec[H] = new MacSpec(h)

sealed abstract class WrapSpec[W <: WrapAlgorithm](val keyLength: Int, val padded: Boolean)
sealed trait AES128KW extends WrapAlgorithm
case object AES128KW extends WrapSpec[AES128KW](16, false), AES128KW
sealed trait AES256KW extends WrapAlgorithm
case object AES256KW extends WrapSpec[AES256KW](32, false), AES256KW
sealed trait AES128KWP extends WrapAlgorithm
case object AES128KWP extends WrapSpec[AES128KWP](16, true), AES128KWP
sealed trait AES256KWP extends WrapAlgorithm
case object AES256KWP extends WrapSpec[AES256KWP](32, true), AES256KWP
object WrapSpec:
  extension [W <: WrapAlgorithm](spec: WrapSpec[W])
    def generate()(using r: Random): SecretKey[W] =
      val a = new Array[Byte](spec.keyLength)
      r.fill(Slice.of(a))
      SecretKey.adopt(a)
  given aes256kwp: WrapSpec[AES256KWP] = AES256KWP
  given aes128kwp: WrapSpec[AES128KWP] = AES128KWP
  given aes256kw: WrapSpec[AES256KW] = AES256KW
  given aes128kw: WrapSpec[AES128KW] = AES128KW

sealed abstract class CurveSpec[C <: Curve](id: DER.Alg, val fieldLength: Int, val pairedHash: HashSpec[? <: SHA2]) extends KeyType[C](id):
  // SEC 1 2.3.3: a point is uncompressed (04, x, y) or compressed (02 or 03, then x), each coordinate the field's
  // length. Any other octets - the point at infinity (00), the hybrid form (06, 07), another length - are no point, so
  // `Malformed`; a point of the right form off the curve is the back end's refusal, `NotOnCurve`.
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    val uncompressed = raw.length == 1 + 2 * fieldLength && raw(0) == 4.toByte
    val compressed = raw.length == 1 + fieldLength && (raw(0) == 2.toByte || raw(0) == 3.toByte)
    if uncompressed || compressed then Right(()) else Left(InvalidKey.Malformed)
sealed trait P256 extends Curve
case object P256 extends CurveSpec[P256](DER.Alg.P256, 32, SHA256), P256
sealed trait P384 extends Curve
case object P384 extends CurveSpec[P384](DER.Alg.P384, 48, SHA384), P384
sealed trait P521 extends Curve
case object P521 extends CurveSpec[P521](DER.Alg.P521, 66, SHA512), P521

/** secp256k1 (SEC 2). */
sealed trait Secp256k1 extends Curve
case object Secp256k1 extends CurveSpec[Secp256k1](DER.Alg.Secp256k1, 32, SHA256), Secp256k1

sealed trait Ed25519 extends SignatureAlgorithm
case object Ed25519 extends KeyType[Ed25519](DER.Alg.Ed25519), Ed25519:
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    if raw.length == 32 then Right(()) else Left(InvalidKey.WrongLength(32, raw.length))
sealed trait X25519 extends AgreementAlgorithm

/** X25519: the seven small-order points are refused at every door, so `agree` is total (RFC 7748
  * 6.1).
  */
case object X25519 extends KeyType[X25519](DER.Alg.X25519), X25519:
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    if raw.length != 32 then Left(InvalidKey.WrongLength(32, raw.length))
    else if DER.x25519LowOrder(raw) then Left(InvalidKey.WeakPoint)
    else Right(())
sealed trait RSA extends SignatureAlgorithm
case object RSA extends KeyType[RSA](DER.Alg.RSA), RSA:
  /** A modulus size: 2048 to 16384 bits, a multiple of 8. */
  final class Size private[kufuli] (val bits: Int)
  def bits(n: Int): Size =
    require(n >= 2048 && n <= 16384 && n % 8 == 0, "RSA modulus size")
    new Size(n)

  /** RSA's public components, as a JWK's or a COSE key's `n` and `e` carry them. */
  final case class Components(modulus: Slice[Read], exponent: Slice[Read])

  // The floor, at every door: the modulus's bit length, not its byte count, so a 2047-bit modulus is
  // under it, read from the key's own encoding before a back end makes the key.
  private def floored(modulus: BigInt): Either[InvalidKey, Unit] =
    if modulus.signum <= 0 then Left(InvalidKey.Malformed)
    else if modulus.bitLength < 2048 || modulus.bitLength > 16384 then Left(InvalidKey.Unsupported)
    else Right(())

  private[kufuli] def spkiOf(components: Components): Either[InvalidKey, Array[Byte]] =
    floored(BigInt(1, components.modulus.toArray)).map(_ => DER.rsaSpki(components.modulus, components.exponent))

  // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } (RFC 8017 A.1.1): an SPKI's subjectPublicKey.
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    DER
      .parse(raw) { r =>
        val key = DER.value(r, 0x30)
        val n = DER.integer(key)
        val _ = DER.integer(key)
        key.end()
        n
      }
      .flatMap(floored)

  // PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, privateKey OCTET STRING } (RFC 5958), whose
  // privateKey is RSAPrivateKey ::= SEQUENCE { version, modulus, ... } (RFC 8017 A.1.2).
  override private[kufuli] def privateCheck(pkcs8: Slice[Read]): Either[InvalidKey, Unit] =
    DER
      .parse(pkcs8) { r =>
        val info = DER.value(r, 0x30)
        val _ = DER.integer(info)
        val _ = DER.value(info, 0x30).rest()
        val octets = DER.value(info, 0x04)
        val key = DER.value(octets, 0x30)
        val _ = DER.integer(key)
        val n = DER.integer(key)
        val _ = key.rest()
        octets.end()
        val _ = info.rest()
        n
      }
      .flatMap(floored)

  extension (r: RSA.type)
    /** A fresh RSA key pair of the named size: RSA's size is never a default. */
    def generate(size: Size)(using keys: Keys[RSA]): KeyPair[RSA] = KeyPair.held(keys.generate(size.bits))
end RSA

/** ML-DSA (FIPS 204). */
sealed abstract class MLDSASpec[M <: SignatureAlgorithm](id: DER.Alg, val publicKeyLength: Int, val signatureLength: Int)
    extends KeyType[M](id):
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    if raw.length == publicKeyLength then Right(()) else Left(InvalidKey.WrongLength(publicKeyLength, raw.length))
sealed trait MLDSA44 extends SignatureAlgorithm
case object MLDSA44 extends MLDSASpec[MLDSA44](DER.Alg.MLDSA44, 1312, 2420), MLDSA44
sealed trait MLDSA65 extends SignatureAlgorithm
case object MLDSA65 extends MLDSASpec[MLDSA65](DER.Alg.MLDSA65, 1952, 3309), MLDSA65
sealed trait MLDSA87 extends SignatureAlgorithm
case object MLDSA87 extends MLDSASpec[MLDSA87](DER.Alg.MLDSA87, 2592, 4627), MLDSA87

/** ML-KEM (FIPS 203). Keys travel raw; an imported key of unknown family has no KEM arm. */
sealed abstract class KemSpec[K <: KemAlgorithm](id: DER.Alg, val publicKeyLength: Int, val ciphertextLength: Int) extends KeyType[K](id):
  // FIPS 203 7.2's encapsulation-key check, at every door on every platform: the length, and each 12-bit
  // coefficient of the first 384k bytes below q = 3329 (the 32 bytes of rho after them take any value).
  // JDK 25 and aws-lc import a key that fails it and refuse it only at use. Public values only.
  override private[kufuli] def rawCheck(raw: Slice[Read]): Either[InvalidKey, Unit] =
    if raw.length != publicKeyLength then Left(InvalidKey.WrongLength(publicKeyLength, raw.length))
    else
      val b = raw.toArray
      val coefficients = (0 until publicKeyLength - 32 by 3).forall { i =>
        val (b0, b1, b2) = (b(i) & 0xff, b(i + 1) & 0xff, b(i + 2) & 0xff)
        (b0 | (b1 & 0x0f) << 8) < 3329 && ((b1 >> 4) | b2 << 4) < 3329
      }
      if coefficients then Right(()) else Left(InvalidKey.Malformed)
end KemSpec
sealed trait MLKEM768 extends KemAlgorithm
case object MLKEM768 extends KemSpec[MLKEM768](DER.Alg.MLKEM768, 1184, 1088), MLKEM768
sealed trait MLKEM1024 extends KemAlgorithm
case object MLKEM1024 extends KemSpec[MLKEM1024](DER.Alg.MLKEM1024, 1568, 1568), MLKEM1024

/** How a signature over key type `A` is computed. A scheme is written only where the choice is
  * real; elsewhere `Scheme.Default` supplies it. RSA has no default: its padding is always named.
  */
sealed trait Scheme[A <: SignatureAlgorithm]
object Scheme:
  /** The scheme of a key type that has one way to sign: EdDSA, ML-DSA without a context. */
  final class Pure[A <: SignatureAlgorithm] private[kufuli] () extends Scheme[A]
  final case class ECDSA[C <: Curve](hash: HashSpec[? <: SHA2]) extends Scheme[C]
  final case class RSAPSS(hash: HashSpec[? <: SHA2]) extends Scheme[RSA]
  final case class RSAPKCS1(hash: HashSpec[? <: SHA2]) extends Scheme[RSA]
  // SHA-1 RSA, reached only as `interop.SHA1withRSA`: no recipe can name SHA-1.
  private[kufuli] case object RSAPKCS1SHA1 extends Scheme[RSA]

  given canEqual: CanEqual[Scheme[?], Scheme[?]] = CanEqual.derived

  /** The scheme a key type signs with when none is named. Absent for RSA. */
  final class Default[A <: SignatureAlgorithm] private[kufuli] (val scheme: Scheme[A])
  object Default:
    given ed25519: Default[Ed25519] = new Default(new Pure)
    given mldsa44: Default[MLDSA44] = new Default(new Pure)
    given mldsa65: Default[MLDSA65] = new Default(new Pure)
    given mldsa87: Default[MLDSA87] = new Default(new Pure)
    given curve: [C <: Curve] => (c: CurveSpec[C]) => Default[C] = new Default(ECDSA[C](c.pairedHash))
end Scheme

object CurveSpec:
  given p256: CurveSpec[P256] = P256
  given p384: CurveSpec[P384] = P384
  given p521: CurveSpec[P521] = P521
  given secp256k1: CurveSpec[Secp256k1] = Secp256k1

object MLDSASpec:
  given mldsa44: MLDSASpec[MLDSA44] = MLDSA44
  given mldsa65: MLDSASpec[MLDSA65] = MLDSA65
  given mldsa87: MLDSASpec[MLDSA87] = MLDSA87
