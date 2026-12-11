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

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

/** Seals and opens records over borrowed slices it never retains, the nonce explicit both ways and
  * the usage budgets counted alike on every platform. Single-fibre: the engine beneath is one
  * prepared context per key.
  */
trait Cipher[A <: AeadAlgorithm] extends AutoCloseable:
  /** Seals `src`, writing `ct || tag` at `dst`'s start; returns the bytes written. */
  def encrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Either[BudgetExhausted.type, Int]

  /** Opens `src` (`ct || tag`) into `dst`; a failure leaves no plaintext and counts toward the
    * forgery budget.
    */
  def decrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Either[AuthFailed.type | BudgetExhausted.type, Int]

  /** Remaining budget, for a key update ahead of the limit (RFC 9001 6). */
  def budget: AeadBudget

/** QUIC header protection (RFC 9001 5.4) prepared for one "quic hp" key: the key schedule is made
  * once and each packet's mask costs one block. Single-fibre, as the record cipher is; a use after
  * `close` raises.
  */
trait HeaderProtector[A <: AeadAlgorithm] extends AutoCloseable:
  /** Writes the 5-byte mask for a 16-byte `sample` of the protected packet into `dst`. */
  def mask(sample: Slice[Read], dst: Slice[Write]): Unit

object HeaderProtector:
  /** A platform's prepared context: no argument checks - they are shared code above it. */
  trait Engine extends AutoCloseable:
    private[kufuli] def mask(sample: Slice[Read], dst: Slice[Write]): Unit

  private[kufuli] def of[A <: AeadAlgorithm](engine: Engine): HeaderProtector[A] = new HeaderProtector[A]:
    private var closed = false // scalafix:ok DisableSyntax.var; the protector's one state, single-fibre
    def mask(sample: Slice[Read], dst: Slice[Write]): Unit =
      if closed then throw IllegalStateException("header protector closed") // scalafix:ok DisableSyntax.throw; use after close is a programmer error
      require(sample.length == 16 && dst.length >= 5, "a 16-byte sample and a 5-byte mask")
      engine.mask(sample, dst)
    def close(): Unit =
      closed = true
      engine.close()
end HeaderProtector

final case class AeadBudget(encryptions: Long, bytes: Long, decryptFailures: Long) derives CanEqual

object Cipher:
  /** A platform's prepared context: no budgets, no argument checks - both are shared code above it. */
  trait Engine extends AutoCloseable:
    private[kufuli] def encrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Int
    private[kufuli] def decrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Option[Int]

  private[kufuli] def budgeted[A <: AeadAlgorithm](engine: Engine, spec: AeadSpec[A], limits: AeadLimits): Cipher[A] = new Cipher[A]:
    // Counted per record on the caller's fibre; the engine beneath is single-fibre too.
    private var encrypts = limits.encryptions // scalafix:ok DisableSyntax.var
    private var octets = limits.bytes // scalafix:ok DisableSyntax.var
    private var failures = limits.decryptFailures // scalafix:ok DisableSyntax.var
    private var closed = false // scalafix:ok DisableSyntax.var
    private val last = new Array[Byte](spec.nonceLength)
    private var sealedOnce = false // scalafix:ok DisableSyntax.var
    private def live(): Unit = if closed then throw IllegalStateException("cipher closed") // scalafix:ok DisableSyntax.throw; use after close is a programmer error
    def encrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Either[BudgetExhausted.type, Int] =
      live()
      require(nonce.length == spec.nonceLength && dst.length >= src.length + spec.tagLength, "record bounds")
      // A nonce repeated from the record before is refused here, on every platform alike: a kept JDK cipher would
      // refuse it itself (`GaloisCounterMode.java:148`), aws-lc and Node would not.
      require(!(sealedOnce && Slice.of(last).contentEquals(nonce)), "a nonce repeated from the previous record")
      if encrypts <= 0 || octets < src.length then Left(BudgetExhausted)
      else
        encrypts -= 1
        octets -= src.length.toLong
        val written = engine.encrypt(dst, src, aad, nonce)
        val _ = nonce.copyInto(Slice.of(last))
        sealedOnce = true
        Right(written)
    end encrypt
    def decrypt(
      dst: Slice[Write],
      src: Slice[Read],
      aad: Slice[Read],
      nonce: Slice[Read]): Either[AuthFailed.type | BudgetExhausted.type, Int] =
      live()
      require(nonce.length == spec.nonceLength, "record bounds")
      if failures <= 0 then Left(BudgetExhausted)
      else
        engine.decrypt(dst, src, aad, nonce) match
          case Some(n) => Right(n)
          case None    =>
            failures -= 1
            Left(AuthFailed)
    end decrypt
    def budget: AeadBudget = AeadBudget(math.max(0L, encrypts), math.max(0L, octets), math.max(0L, failures))
    def close(): Unit =
      closed = true
      engine.close()
end Cipher
