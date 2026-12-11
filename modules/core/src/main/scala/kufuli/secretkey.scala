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

/** A symmetric key of algorithm `A`: on the JVM kufuli's own JCA `SecretKey`, wiped at `destroy`;
  * on Node a `KeyObject`; on Native boilerplate `Secret` bytes. Its bytes never leave except by
  * wrapping.
  */
opaque type SecretKey[A <: SymmetricAlgorithm] = Held[SecretHandle]
object SecretKey:
  private[kufuli] def held[A <: SymmetricAlgorithm](h: Held[SecretHandle]): SecretKey[A] = h
  private[kufuli] def adopt[A <: SymmetricAlgorithm](bytes: Array[Byte]): SecretKey[A] = Platform.holdSecret(bytes)
  private def of[A <: SymmetricAlgorithm](expected: Int, bytes: Slice[Read]): Either[InvalidKey, SecretKey[A]] =
    if bytes.length == expected then Right(adopt(bytes.toArray)) else Left(InvalidKey.WrongLength(expected, bytes.length))

  extension (door: SecretKey.type)
    /** Raw key material from the caller, length-checked and copied; the caller's buffer stays
      * theirs.
      */
    def of[A <: AeadAlgorithm](spec: AeadSpec[A])(bytes: Slice[Read]): Either[InvalidKey, SecretKey[A]] = SecretKey.of(spec.keyLength, bytes)
    @targetName("ofMac")
    def of[H <: HashAlgorithm](spec: MacSpec[H])(bytes: Slice[Read]): Either[InvalidKey, SecretKey[HMAC[H]]] =
      if spec.admits(bytes.length) then Right(adopt(bytes.toArray)) else Left(InvalidKey.WrongLength(spec.hash.length, bytes.length))
    @targetName("ofWrap")
    def of[W <: WrapAlgorithm](spec: WrapSpec[W])(bytes: Slice[Read]): Either[InvalidKey, SecretKey[W]] = SecretKey.of(spec.keyLength, bytes)
    @targetName("ofBlock")
    def of[B <: SymmetricAlgorithm](spec: interop.BlockSpec[B])(bytes: Slice[Read]): Either[InvalidKey, SecretKey[B]] =
      SecretKey.of(spec.keyLength, bytes)
  end extension

  extension [A <: SymmetricAlgorithm](k: SecretKey[A])
    private[kufuli] def use[B](f: SecretHandle => B): B = k.use(f)
    private[kufuli] def length: Int = k.use(Platform.secretLength)

    /** Refuses every later use; the back end's copy goes once no use is in flight. */
    def destroy(): Unit = k.destroy()

  extension [A <: AeadAlgorithm](k: SecretKey[A])
    /** Whole-message AEAD under an explicit nonce: the protocol tier, for formats that own their
      * layout. The at-rest recipe is `seal`.
      */
    def encrypt(nonce: Nonce[A], aad: Slice[Read], plaintext: Slice[Read])(using a: AEAD[A]): Bytes =
      Bytes.fill(plaintext.length + AEAD.tagLength)(dst => k.use(h => a.encrypt(h, Slice.of(nonce.octets), aad, plaintext, dst)))

    /** The plaintext in a buffer the caller owns and wipes; nothing is written on failure. */
    def decrypt(nonce: Nonce[A], aad: Slice[Read], ciphertext: Slice[Read])(using a: AEAD[A]): Either[AuthFailed.type, Slice[Write]] =
      k.use(h => a.decrypt(h, Slice.of(nonce.octets), aad, ciphertext)).map(Slice.of(_)).toRight(AuthFailed)

    /** Seals at rest: a versioned box whose header and `aad` are authenticated, its nonce drawn
      * here.
      */
    def seal(plaintext: Slice[Read], aad: Slice[Read])(using AEAD[A], Random, AeadSpec[A]): SealedBox[A] =
      SealedBox.seal(k, None, plaintext, aad)
    def open(box: SealedBox[A], aad: Slice[Read])(using AEAD[A], AeadSpec[A]): Either[AuthFailed.type, Slice[Write]] =
      SealedBox.open(k, box, aad)

    /** The record tier's header protection (RFC 9001 5.4), prepared: this key is the packet
      * protection's "quic hp" key, and each packet's mask comes from the returned protector.
      */
    def headerProtector()(using h: HeaderProtection[A]): HeaderProtector[A] = HeaderProtector.of(k.use(h.engine))

    /** The record tier: a prepared, single-fibre engine under the algorithm's usage limits. */
    def cipher()(using a: AEAD[A], spec: AeadSpec[A]): Cipher[A] = k.cipher(spec.limits)
    def cipher(limits: AeadLimits)(using a: AEAD[A], spec: AeadSpec[A]): Cipher[A] =
      Cipher.budgeted(k.use(a.engine), spec, limits)
  end extension

  extension [H <: HashAlgorithm](k: SecretKey[HMAC[H]])
    def tag(data: Slice[Read])(using m: MAC[H]): Tag[HMAC[H]] = Tag.adopt(k.use(h => m.tag(h, data)))

    /** Recomputes and compares in constant time: the one compare site for every MAC surface. */
    def verify(data: Slice[Read], tag: Tag[HMAC[H]])(using m: MAC[H]): Either[SignatureRejected.type, Unit] =
      if Slice.of(k.use(h => m.tag(h, data))).constantTimeEquals(Slice.of(tag.octets)) then Right(()) else Left(SignatureRejected)

    /** A prepared MAC for many messages under this key, to hand a module the operation and never
      * the key.
      */
    def authenticator()(using m: MAC[H]): Authenticator[H] = Authenticator(k)

  extension [W <: WrapAlgorithm](kek: SecretKey[W])
    /** Wraps a symmetric key (RFC 3394, 5649). The wrapped form names no algorithm, so the caller's
      * schema binds it to one, and the unwrap names it.
      */
    def wrap[A <: SymmetricAlgorithm](target: SecretKey[A])(using w: Wrap[W], spec: WrapSpec[W]): Either[NotWrappable.type, Bytes] =
      if !spec.padded && target.length % 8 != 0 then Left(NotWrappable)
      else Right(Bytes(kek.use(k => target.use(t => w.wrapKey(k, t)))))

    def unwrap[A <: AeadAlgorithm](wrapped: Slice[Read], as: AeadSpec[A])(using
      w: Wrap[W]): Either[AuthFailed.type | InvalidKey, SecretKey[A]] =
      // A length RFC 3394 and 5649 do not admit is refused here, alike on every platform: node:crypto's wrap cipher
      // unwraps an empty input to nothing.
      if wrapped.length < 16 || wrapped.length % 8 != 0 then Left(AuthFailed)
      else
        kek.use(k => w.unwrap(k, wrapped)).toRight[AuthFailed.type | InvalidKey](AuthFailed).flatMap { bytes =>
          if bytes.length == as.keyLength then Right(SecretKey.adopt[A](bytes))
          else
            Slice.of(bytes).wipe()
            Left(InvalidKey.WrongLength(as.keyLength, bytes.length))
        }
  end extension

  // ECB and the IV modes are separate spec types, so the call that fits the mode is the only one that compiles; a
  // wire IV of the wrong length is a typed refusal.
  extension [B <: SymmetricAlgorithm](k: SecretKey[B])
    @targetName("encryptECB")
    def encrypt(plaintext: Slice[Read])(using spec: interop.ECBSpec[B], b: interop.Blocks): Bytes =
      Bytes(k.use(h => b.encrypt(spec.name, h, None, plaintext)))
    @targetName("decryptECB")
    def decrypt(ciphertext: Slice[Read])(using spec: interop.ECBSpec[B], b: interop.Blocks): Either[codec.Malformed, Slice[Write]] =
      k.use(h => b.decrypt(spec.name, h, None, ciphertext)).map(Slice.of(_)).toRight(codec.Malformed("padding"))
    @targetName("encryptIV")
    def encrypt(iv: Slice[Read], plaintext: Slice[Read])(using spec: interop.IVSpec[B], b: interop.Blocks): Either[codec.Malformed, Bytes] =
      if iv.length != spec.ivLength then Left(codec.Malformed(s"this mode's IV is ${spec.ivLength} bytes"))
      else Right(Bytes(k.use(h => b.encrypt(spec.name, h, Some(iv), plaintext))))
    @targetName("decryptIV")
    def decrypt(iv: Slice[Read], ciphertext: Slice[Read])(using
      spec: interop.IVSpec[B],
      b: interop.Blocks): Either[codec.Malformed, Slice[Write]] =
      if iv.length != spec.ivLength then Left(codec.Malformed(s"this mode's IV is ${spec.ivLength} bytes"))
      else k.use(h => b.decrypt(spec.name, h, Some(iv), ciphertext)).map(Slice.of(_)).toRight(codec.Malformed("padding"))
  end extension
end SecretKey

/** A prepared MAC: tags and verifies many messages under one key, single-fibre. */
final class Authenticator[H <: HashAlgorithm] private[kufuli] (key: SecretKey[HMAC[H]])(using m: MAC[H]):
  def tag(data: Slice[Read]): Tag[HMAC[H]] = key.tag(data)
  def verify(data: Slice[Read], tag: Tag[HMAC[H]]): Either[SignatureRejected.type, Unit] = key.verify(data, tag)
