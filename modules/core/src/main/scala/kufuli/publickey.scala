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

import boilerplate.Read
import boilerplate.Slice

/** A public key of algorithm `A`: the back end's key object. Compared through its SPKI. */
opaque type PublicKey[A <: Algorithm] = Held[PublicHandle]
object PublicKey:
  private[kufuli] def held[A <: Algorithm](h: Held[PublicHandle]): PublicKey[A] = h
  extension [A <: Algorithm](k: PublicKey[A]) private[kufuli] def use[B](f: PublicHandle => B): B = k.use(f)

  extension [A <: SignatureAlgorithm](k: PublicKey[A])
    def verify(data: Slice[Read], signature: Signature[A])(using
      s: Signing[A],
      d: Scheme.Default[A]): Either[SignatureRejected.type, Unit] =
      k.verify(data, signature, d.scheme)
    def verify(data: Slice[Read], signature: Signature[A], scheme: Scheme[A])(using s: Signing[A]): Either[SignatureRejected.type, Unit] =
      if k.use(h => s.verify(h, data, signature.toSlice, scheme)) then Right(()) else Left(SignatureRejected)

    /** A prepared verifier for many messages under this key and scheme. */
    def verifier()(using s: Signing[A], d: Scheme.Default[A]): Verifier[A] = Verifier(k, d.scheme)
    def verifier(scheme: Scheme[A])(using s: Signing[A]): Verifier[A] = Verifier(k, scheme)

  extension (k: PublicKey[RSA])
    /** RSA encryption to this key: OAEP, or a form a counterparty mandates (`interop`). */
    def encrypt(plaintext: Slice[Read], scheme: OAEP | interop.PKCS1v15.type | interop.OAEPSHA1.type)(using
      c: RSACrypt): boilerplate.Bytes =
      boilerplate.Bytes(k.use(h => c.encrypt(h, plaintext, scheme)))
    @targetName("encryptSplit")
    def encrypt(plaintext: Slice[Read], scheme: OAEP.Split)(using c: RSACrypt)(using SplitMGF1): boilerplate.Bytes =
      boilerplate.Bytes(k.use(h => c.encrypt(h, plaintext, scheme)))

  extension [K <: KemAlgorithm](k: PublicKey[K])
    /** A fresh shared secret and the ciphertext that carries it to this key's holder (FIPS 203). */
    def encapsulate()(using kem: KEM[K]): Encapsulated[K] =
      val (secret, ct) = k.use(kem.encapsulate)
      Encapsulated(SharedSecret.adopt(secret), KemCiphertext.adopt(ct))

  extension [A <: Algorithm](k: PublicKey[A])
    def spki(using keys: Keys[A]): SPKI = SPKI.adopt(k.use(keys.spki))
    def raw(using r: RawKeys[A]): Raw = Raw.adopt(k.use(r.raw))

  extension [C <: Curve](k: PublicKey[C])
    // Not `raw(form)`: beside the generic `raw`, that overload makes a bare `raw` on a curve key a function (Scala
    // 3.9.0).
    /** Its SEC 1 point in the form named (2.3.3): `raw` is the uncompressed one, as every
      * platform's SPKI carries it; the compressed one is what Bitcoin's keys use.
      */
    def point(form: PointForm)(using r: RawKeys[C]): Raw = form match
      case PointForm.Uncompressed => k.raw
      case PointForm.Compressed   =>
        val u = k.raw.toSlice
        val n = (u.length - 1) / 2
        val out = new Array[Byte](1 + n)
        out(0) = (2 | (u(u.length - 1) & 1)).toByte
        val _ = u.slice(1, 1 + n).copyInto(Slice.of(out).drop(1))
        Raw.adopt(out)
  end extension

  extension (door: PublicKey.type)
    /** A SubjectPublicKeyInfo of a family the protocol fixes: the blob must name exactly that
      * family, and its key passes the family's raw-form check.
      */
    def parse[A <: Algorithm](alg: KeyType[A])(der: SPKI)(using keys: Keys[A]): Either[InvalidKey, PublicKey[A]] =
      DER
        .requireSpki(der.toSlice, alg.oid)
        .flatMap(_ => DER.spkiBits(der.toSlice))
        .flatMap(alg.rawCheck)
        .flatMap(_ => keys.publicOf(der.toSlice).left.map(_ => alg.refusal))
        .map(h => Platform.holdPublic(h))

    /** The bare public-key octets of a family that defines them. */
    @targetName("parseRaw")
    def parse[A <: Algorithm](alg: KeyType[A])(raw: Raw)(using r: RawKeys[A]): Either[InvalidKey, PublicKey[A]] =
      alg.rawCheck(raw.toSlice).flatMap(_ => r.publicRaw(raw.toSlice).left.map(_ => alg.refusal)).map(h => Platform.holdPublic(h))

    /** An RSA key from its components, as a JWK or a COSE key carries them; the 2048-bit floor
      * applies.
      */
    def of(alg: RSA.type)(components: RSA.Components)(using keys: Keys[RSA]): Either[InvalidKey, PublicKey[RSA]] =
      alg
        .spkiOf(components)
        .flatMap(spki => keys.publicOf(Slice.of(spki)).left.map(_ => InvalidKey.Malformed))
        .map(h => Platform.holdPublic(h))
  end extension
end PublicKey

/** A KEM's shared secret and the ciphertext for the recipient. */
final case class Encapsulated[K <: KemAlgorithm](secret: SharedSecret, ciphertext: KemCiphertext[K])

/** A prepared verifier: many messages under one key and scheme. */
final class Verifier[A <: SignatureAlgorithm] private[kufuli] (key: PublicKey[A], scheme: Scheme[A])(using s: Signing[A]):
  def verify(data: Slice[Read], signature: Signature[A]): Either[SignatureRejected.type, Unit] = key.verify(data, signature, scheme)
