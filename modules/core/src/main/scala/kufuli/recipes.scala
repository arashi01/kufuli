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

// Recipes: the safe path for a task, composed from published constructions over back-end primitives.
// None adds a primitive of kufuli's own.

/** A self-describing sealed ciphertext: `0x01 || nonce || ct || tag`, or `0x02 || keyId(4) || nonce
  * || ct || tag` under a keyring. The header is part of the associated data, so re-heading a box
  * fails to open.
  */
opaque type SealedBox[A <: AeadAlgorithm] = Bytes
object SealedBox:
  def parse[A <: AeadAlgorithm](spec: AeadSpec[A])(bytes: Slice[Read]): Either[codec.Malformed, SealedBox[A]] =
    val min = 1 + spec.nonceLength + spec.tagLength
    if bytes.length >= min && bytes(0) == 1.toByte || bytes.length >= min + 4 && bytes(0) == 2.toByte then Right(Bytes(bytes))
    else Left(codec.Malformed("not a sealed box"))
  extension [A <: AeadAlgorithm](b: SealedBox[A])
    def bytes: Bytes = b
    def toSlice: Slice[Read] = boilerplate.Bytes.toSlice(b)
  given canEqual: [A <: AeadAlgorithm] => CanEqual[SealedBox[A], SealedBox[A]] = CanEqual.derived

  private[kufuli] def seal[A <: AeadAlgorithm](key: SecretKey[A], id: Option[KeyId], plaintext: Slice[Read], aad: Slice[Read])(using
    a: AEAD[A],
    r: Random,
    spec: AeadSpec[A]
  ): SealedBox[A] =
    val header = id.fold(Array[Byte](1)) { i =>
      val h = new Array[Byte](5)
      h(0) = 2
      Slice.of(h).writeBE[Int](1, i.value)
      h
    }
    val nonce = Nonce.random(spec)
    // The box written once, where it is kept: header, nonce, then the ciphertext the back end writes in place.
    Bytes.fill(header.length + nonce.octets.length + plaintext.length + AEAD.tagLength) { dst =>
      val _ = Slice.of(header).copyInto(dst)
      val _ = Slice.of(nonce.octets).copyInto(dst.drop(header.length))
      key.use(k =>
        a.encrypt(k, Slice.of(nonce.octets), Slice.of(header ++ aad.toArray), plaintext, dst.drop(header.length + nonce.octets.length))
      )
    }
  end seal

  private[kufuli] def open[A <: AeadAlgorithm](key: SecretKey[A], box: SealedBox[A], aad: Slice[Read])(using
    a: AEAD[A],
    spec: AeadSpec[A]
  ): Either[AuthFailed.type, Slice[Write]] =
    val b = box.toSlice
    val headerLength = if b(0) == 2.toByte then 5 else 1
    val bound = b.take(headerLength).toArray ++ aad.toArray
    key
      .use(k => a.decrypt(k, b.slice(headerLength, headerLength + spec.nonceLength), Slice.of(bound), b.drop(headerLength + spec.nonceLength)))
      .map(Slice.of(_))
      .toRight(AuthFailed)

  private[kufuli] def keyId[A <: AeadAlgorithm](box: SealedBox[A]): Option[KeyId] =
    if box.toSlice(0) == 2.toByte then Some(KeyId(box.toSlice.readBE[Int](1))) else None
end SealedBox

/** An immutable ring of keys of one algorithm: seal or tag under the primary, open or verify under
  * any key it holds. Rotation is a value (`rotated`); a version-1 box opens by bounded trial.
  */
final class Keyring[A <: SymmetricAlgorithm] private (
  private[kufuli] val primary: (KeyId, SecretKey[A]),
  private[kufuli] val others: List[(KeyId, SecretKey[A])])
object Keyring:
  def of[A <: SymmetricAlgorithm](primary: (KeyId, SecretKey[A]), others: (KeyId, SecretKey[A])*): Either[DuplicateKeyId.type, Keyring[A]] =
    val ids = primary._1 :: others.map(_._1).toList
    if ids.distinct.length == ids.length then Right(new Keyring(primary, others.toList)) else Left(DuplicateKeyId)
  extension [A <: SymmetricAlgorithm](ring: Keyring[A])
    private[kufuli] def all: List[(KeyId, SecretKey[A])] = ring.primary :: ring.others
    def rotated(next: (KeyId, SecretKey[A])): Either[DuplicateKeyId.type, Keyring[A]] =
      if ring.all.exists(_._1 == next._1) then Left(DuplicateKeyId) else Right(new Keyring(next, ring.all))
  extension [A <: AeadAlgorithm](ring: Keyring[A])
    @targetName("ringSeal")
    def seal(plaintext: Slice[Read], aad: Slice[Read])(using AEAD[A], Random, AeadSpec[A]): SealedBox[A] =
      SealedBox.seal(ring.primary._2, Some(ring.primary._1), plaintext, aad)
    @targetName("ringOpen")
    def open(box: SealedBox[A], aad: Slice[Read])(using AEAD[A], AeadSpec[A]): Either[AuthFailed.type, Slice[Write]] =
      SealedBox.keyId(box) match
        case Some(id) => ring.all.collectFirst { case (i, k) if i == id => k }.toRight(AuthFailed).flatMap(SealedBox.open(_, box, aad))
        case None     => ring.all.iterator.map((_, k) => SealedBox.open(k, box, aad)).find(_.isRight).getOrElse(Left(AuthFailed))
  extension [H <: HashAlgorithm](ring: Keyring[HMAC[H]])
    @targetName("ringTag")
    def tag(data: Slice[Read])(using MAC[H]): Tag[HMAC[H]] = ring.primary._2.tag(data)
    @targetName("ringVerify")
    def verify(data: Slice[Read], tag: Tag[HMAC[H]])(using MAC[H]): Either[SignatureRejected.type, Unit] =
      if ring.all.exists((_, k) => k.verify(data, tag).isRight) then Right(()) else Left(SignatureRejected)
end Keyring
