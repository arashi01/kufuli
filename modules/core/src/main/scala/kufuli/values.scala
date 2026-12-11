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

import scala.annotation.targetName

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write
import boilerplate.codec

// Owned values: immutable, owned by the value, read through `toSlice` without a copy. They sit over
// boilerplate's `Bytes`, which compares by content and not in constant time, so they carry public
// values only. A digest is compared where its secret is, so `Digest` is kufuli's own with a
// constant-time `==`; a MAC tag has no `==` at all.

/** A digest under hash `D`. Equal by content in time independent of content, since a digest of a
  * token or a key is compared where the secret is; hashed by content.
  */
final class Digest[D <: HashAlgorithm] private (private val value: Bytes):
  override def equals(that: Any): Boolean = that match
    case d: Digest[?] => Bytes.toSlice(value).constantTimeEquals(Bytes.toSlice(d.value))
    case _            => false
  override def hashCode: Int = value.hashCode
  override def toString: String = s"Digest(${codec.Hex.encode(Bytes.toSlice(value))})"
object Digest:
  private[kufuli] def adopt[D <: HashAlgorithm](a: Array[Byte]): Digest[D] = new Digest(Bytes(a))

  /** A digest received from elsewhere, its length checked against the hash. */
  def parse[D <: HashAlgorithm](hash: HashSpec[D])(bytes: Slice[Read]): Either[codec.Malformed, Digest[D]] =
    if bytes.length == hash.length then Right(new Digest(Bytes(bytes)))
    else Left(codec.Malformed(s"a ${hash.name} digest is ${hash.length} bytes"))
  extension [D <: HashAlgorithm](d: Digest[D])
    def bytes: Bytes = d.value
    def toSlice: Slice[Read] = Bytes.toSlice(d.value)
    def hex: String = codec.Hex.encode(d.toSlice)
  given canEqual: [D <: HashAlgorithm] => CanEqual[Digest[D], Digest[D]] = CanEqual.derived
end Digest

/** A signature by key type `A`: raw Ed25519 and ML-DSA octets, fixed-width `r || s` for ECDSA, the
  * signature octets for RSA. Equal by content: signatures are public.
  */
opaque type Signature[A <: SignatureAlgorithm] = Bytes
object Signature:
  private[kufuli] def adopt[A <: SignatureAlgorithm](a: Array[Byte]): Signature[A] = Bytes(a)
  def parse(alg: Ed25519)(bytes: Slice[Read]): Either[codec.Malformed, Signature[Ed25519]] =
    val _ = alg
    if bytes.length == 64 then Right(Bytes(bytes)) else Left(codec.Malformed("an Ed25519 signature is 64 bytes"))
  @targetName("parseCurve")
  def parse[C <: Curve](curve: CurveSpec[C])(bytes: Slice[Read]): Either[codec.Malformed, Signature[C]] =
    if bytes.length == 2 * curve.fieldLength then Right(Bytes(bytes)) else Left(codec.Malformed("an ECDSA signature is r || s"))
  @targetName("parseMLDSA")
  def parse[M <: SignatureAlgorithm](spec: MLDSASpec[M])(bytes: Slice[Read]): Either[codec.Malformed, Signature[M]] =
    if bytes.length == spec.signatureLength then Right(Bytes(bytes)) else Left(codec.Malformed("ML-DSA signature length"))
  @targetName("parseRSA")
  def parse(alg: RSA)(bytes: Slice[Read]): Either[codec.Malformed, Signature[RSA]] =
    val _ = alg
    if bytes.nonEmpty then Right(Bytes(bytes)) else Left(codec.Malformed("empty RSA signature"))

  /** An ECDSA signature in DER, `SEQUENCE { INTEGER r, INTEGER s }`, as X.509, CMS and TLS carry
    * it. JOSE and COSE carry `r || s`, kufuli's own form.
    */
  opaque type DER = Bytes
  object DER:
    def apply(bytes: Slice[Read]): DER = Bytes(bytes)
    extension (d: DER) def toSlice: Slice[Read] = Bytes.toSlice(d)

  /** A DER ECDSA signature, strictly: one encoding per signature. */
  @targetName("parseCurveDER")
  def parse[C <: Curve](curve: CurveSpec[C])(der: DER): Either[codec.Malformed, Signature[C]] =
    kufuli.DER
      .ecdsaDerToRaw(der.toSlice, curve.fieldLength)
      .map(a => Bytes(a))
      .left
      .map(_ => codec.Malformed("not a DER ECDSA signature for this curve"))

  extension [A <: SignatureAlgorithm](s: Signature[A])
    def bytes: Bytes = s
    def toSlice: Slice[Read] = Bytes.toSlice(s)
  extension [C <: Curve](s: Signature[C])
    /** The DER form of an ECDSA signature. */
    def der: DER = Bytes(kufuli.DER.ecdsaRawToDer(s.toSlice.toArray))
  given canEqual: [A <: SignatureAlgorithm] => CanEqual[Signature[A], Signature[A]] = CanEqual.derived
end Signature

/** A MAC tag under key type `H`, without `==`: a tag is checked only through the key's
  * constant-time `verify`, so comparing a received tag by content cannot be written.
  */
opaque type Tag[H <: MacAlgorithm] = Array[Byte]
object Tag:
  private[kufuli] def adopt[H <: MacAlgorithm](a: Array[Byte]): Tag[H] = a
  def parse[H <: HashAlgorithm](spec: MacSpec[H])(bytes: Slice[Read]): Either[codec.Malformed, Tag[HMAC[H]]] =
    if bytes.length == spec.hash.length then Right(bytes.toArray) else Left(codec.Malformed("tag length"))
  extension [H <: MacAlgorithm](t: Tag[H])
    /** The tag's octets to send; a tag received is checked only by the key's `verify`. */
    def bytes: Bytes = Bytes(Slice.of(t))
    private[kufuli] def octets: Array[Byte] = t

/** A nonce for AEAD algorithm `A`. */
opaque type Nonce[A <: AeadAlgorithm] = Array[Byte]
object Nonce:
  private[kufuli] def adopt[A <: AeadAlgorithm](a: Array[Byte]): Nonce[A] = a
  extension [A <: AeadAlgorithm](n: Nonce[A])
    private[kufuli] def octets: Array[Byte] = n
    def bytes: Bytes = Bytes(Slice.of(n))

  /** A nonce received on the wire, its length checked: decrypting what a counterparty's format
    * sent.
    */
  def parse[A <: AeadAlgorithm](spec: AeadSpec[A])(bytes: Slice[Read]): Either[codec.Malformed, Nonce[A]] =
    if bytes.length == spec.nonceLength then Right(bytes.toArray)
    else Left(codec.Malformed(s"a nonce for this AEAD is ${spec.nonceLength} bytes"))

  extension (door: Nonce.type)
    /** A fresh random nonce for one encryption. A draw, so an extension the effect tier mirrors. */
    def random[A <: AeadAlgorithm](spec: AeadSpec[A])(using r: Random): Nonce[A] =
      val a = new Array[Byte](spec.nonceLength)
      r.fill(Slice.of(a))
      a

  /** RFC 9846 5.3: the static IV XORed with the big-endian sequence number, written to `dst`. */
  def xorInto(iv: Slice[Read], sequence: Long, dst: Slice[Write]): Unit =
    require(iv.length >= 8 && dst.length >= iv.length, "xorInto bounds")
    val _ = iv.copyInto(dst)
    var i = 0 // scalafix:ok DisableSyntax.var; per-record hot path: eight iterations, no allocation
    while i < 8 do // scalafix:ok DisableSyntax.while
      val j = iv.length - 1 - i
      dst(j) = (dst(j) ^ ((sequence >>> (8 * i)) & 0xff).toByte).toByte
      i += 1
end Nonce

/** A KEM ciphertext for scheme `K`, its length checked at construction so decapsulation is total. */
opaque type KemCiphertext[K <: KemAlgorithm] = Bytes
object KemCiphertext:
  private[kufuli] def adopt[K <: KemAlgorithm](a: Array[Byte]): KemCiphertext[K] = Bytes(a)
  def parse[K <: KemAlgorithm](spec: KemSpec[K])(bytes: Slice[Read]): Either[codec.Malformed, KemCiphertext[K]] =
    if bytes.length == spec.ciphertextLength then Right(Bytes(bytes)) else Left(codec.Malformed("KEM ciphertext length"))
  extension [K <: KemAlgorithm](c: KemCiphertext[K]) def bytes: Bytes = c

/** An identifier for a key within a [[Keyring]]; ids come from configuration. */
opaque type KeyId = Int
object KeyId:
  def apply(value: Int): KeyId = value
  extension (id: KeyId) def value: Int = id
  given canEqual: CanEqual[KeyId, KeyId] = CanEqual.derived
