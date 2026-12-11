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

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

/** Content larger than memory sealed in segments: age's STREAM over a 96-bit-nonce AEAD. The
  * stream's key is derived from the caller's key, a random salt (the header) and the caller's
  * identity, so two streams under one key cannot be swapped; each segment's nonce counts it and
  * marks the final one, so reordering, dropping or truncating segments fails to open.
  */
object Segments:
  /** The header's length: the salt the stream's key is derived with, stored ahead of the segments. */
  val headerLength: Int = 32
  private val label = "kufuli segments v1 ".getBytes("US-ASCII").nn

  // Segment i's nonce: an 11-octet big-endian counter, then the final-segment flag.
  private def nonce(i: Long, last: Boolean): Array[Byte] =
    val n = new Array[Byte](12)
    Slice.of(n).writeBE[Long](3, i)
    n(11) = if last then 1 else 0
    n

  /** Seals one stream's segments in order, single-fibre. */
  final class Sealer[A <: AeadAlgorithm] private[kufuli] (key: SecretKey[A], val header: Bytes)(using a: AEAD[A]) extends AutoCloseable:
    private var next = 0L // scalafix:ok DisableSyntax.var; the stream's position, which each seal advances

    /** Seals the next segment; after the final one the stream's key is gone, so a further seal
      * raises.
      */
    def seal(segment: Slice[Read], last: Boolean): Bytes =
      val out = Bytes.fill(segment.length + AEAD.tagLength)(dst =>
        key.use(h => a.encrypt(h, Slice.of(nonce(next, last)), Slice.of(Array.emptyByteArray), segment, dst))
      )
      next += 1
      if last then close()
      out

    /** Ends the stream's key, sealed to the end or not. */
    def close(): Unit = key.destroy()
  end Sealer

  /** Opens one stream's segments in order, single-fibre. */
  final class Opener[A <: AeadAlgorithm] private[kufuli] (key: SecretKey[A])(using a: AEAD[A]) extends AutoCloseable:
    private var next = 0L // scalafix:ok DisableSyntax.var; the stream's position, which each open advances
    private var finished = false // scalafix:ok DisableSyntax.var; whether the final segment has opened

    /** Opens the next segment; one out of order, from another stream, or opened after the final one
      * is AuthFailed.
      */
    def open(segment: Slice[Read], last: Boolean): Either[AuthFailed.type, Slice[Write]] =
      if finished then Left(AuthFailed)
      else
        val opened =
          key
            .use(h => a.decrypt(h, Slice.of(nonce(next, last)), Slice.of(Array.emptyByteArray), segment))
            .map(Slice.of(_))
            .toRight(AuthFailed)
        if opened.isRight then
          next += 1
          finished = last
        opened

    /** Ends the stream's key, and refuses a stream that ended before its final segment. */
    def finish(): Either[AuthFailed.type, Unit] =
      close()
      if finished then Right(()) else Left(AuthFailed)

    def close(): Unit = key.destroy()
  end Opener

  // HKDF-Extract keyed by the caller's key is HMAC(key, salt): the caller's key never leaves its handle.
  private def streamKey[A <: AeadAlgorithm](key: SecretKey[A], salt: Slice[Read], identity: Slice[Read])(using
    m: MAC[SHA256],
    k: KDF,
    spec: AeadSpec[A]): SecretKey[A] =
    require(spec.nonceLength == 12, "STREAM's nonce is 96 bits")
    val prk = key.use(h => m.tag(h, salt))
    try SecretKey.adopt(k.expand(SHA256, Slice.of(prk), Slice.of(label ++ identity.toArray), spec.keyLength))
    finally Slice.of(prk).wipe()

  extension (s: Segments.type)
    /** A stream sealed under `key` for `identity`, its header drawn from `Random`. */
    def sealer[A <: AeadAlgorithm](
      key: SecretKey[A],
      identity: Slice[Read])(using a: AEAD[A], m: MAC[SHA256], r: Random, k: KDF, spec: AeadSpec[A]): Sealer[A] =
      val salt = Random.bytes(headerLength)
      new Sealer[A](streamKey(key, salt.toSlice, identity), salt)

    /** A stream opened under `key` for `identity` from its stored header. */
    def opener[A <: AeadAlgorithm](key: SecretKey[A], header: Slice[Read], identity: Slice[Read])(using
      a: AEAD[A],
      m: MAC[SHA256],
      k: KDF,
      spec: AeadSpec[A]): Opener[A] =
      new Opener[A](streamKey(key, header, identity))
  end extension
end Segments
