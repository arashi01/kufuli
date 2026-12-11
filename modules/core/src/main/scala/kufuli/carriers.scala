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
// The carriers whose view is a secret live here alone: the file-level capture-checking import that
// makes their `Slice^` continuations enforceable also withholds the file from the formatters, so the
// cost stays off the rest of the surface. Enforcement is non-viral: a consumer compiled without the
// import sees ordinary function types.
package kufuli

import scala.annotation.targetName
import scala.language.experimental.captureChecking

import boilerplate.Read
import boilerplate.Secret
import boilerplate.Slice
import boilerplate.Write

/** A shared secret from key agreement or KEM decapsulation, never exposed raw: its bytes are reachable
  * only inside `use`, and `destroy` erases them.
  */
opaque type SharedSecret = Secret
object SharedSecret:
  private[kufuli] def adopt(a: Array[Byte]): SharedSecret = Secret.adopt(Slice.of(a))
  extension (z: SharedSecret)
    /** Borrows the bytes for `f`; a concurrent `destroy` waits for the borrow to end. */
    def use[A](f: Slice[Read]^ => A): A = Secret.use(z)(f)
    def destroy(): Unit = Secret.destroy(z)()

    /** Extract then expand to a key of algorithm `A`: the common derivation after agreement. */
    def deriveKey[A <: AeadAlgorithm](hash: HashSpec[? <: SHA2], salt: Slice[Read], info: Slice[Read], as: AeadSpec[A])(using k: KDF): SecretKey[A] =
      val prk = Secret.use(z)(ikm => k.extract(hash, salt, ikm))
      try SecretKey.adopt(k.expand(hash, Slice.of(prk), info, as.keyLength))
      finally Slice.of(prk).wipe()
  end extension
end SharedSecret

/** An HKDF pseudorandom key; erasable and borrowed like [[SharedSecret]]. */
opaque type PRK = Secret
object PRK:
  private[kufuli] def adopt(a: Array[Byte]): PRK = Secret.adopt(Slice.of(a))
  extension (p: PRK)
    @targetName("usePrk")
    def use[A](f: Slice[Read]^ => A): A = Secret.use(p)(f)
    @targetName("destroyPrk")
    def destroy(): Unit = Secret.destroy(p)()
  extension (door: PRK.type)
    /** A secret a protocol hands over as bytes - a TLS or QUIC traffic secret from the platform's TLS library, an
      * exporter's output - as the key HKDF-Expand-Label derives from; its length is the hash's.
      */
    def of(hash: HashSpec[? <: SHA2])(bytes: Slice[Read]): Either[InvalidKey, PRK] =
      if bytes.length == hash.length then Right(adopt(bytes.toArray)) else Left(InvalidKey.WrongLength(hash.length, bytes.length))
end PRK

/** HKDF (RFC 5869) with Extract and Expand apart, as the TLS and QUIC schedules need, and Expand-Label
  * (RFC 9846 7.1) owned here so its layout is written once.
  */
object HKDF:
  extension (h: HKDF.type)
    def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read])(using k: KDF): PRK = PRK.adopt(k.extract(hash, salt, ikm))

    /** Raw output in a buffer the caller owns and wipes. */
    def expand(hash: HashSpec[? <: SHA2], prk: PRK, info: Slice[Read], length: Int)(using k: KDF): Slice[Write] =
      require(length > 0 && length <= 255 * hash.length, "HKDF output length")
      Slice.of(prk.use(p => k.expand(hash, p, info, length)))
    def expandLabel(hash: HashSpec[? <: SHA2], prk: PRK, label: String, context: Slice[Read], length: Int)(using KDF): Slice[Write] =
      HKDF.expand(hash, prk, HKDF.label(label, context, length), length)

  private[kufuli] def label(label: String, context: Slice[Read], length: Int): Slice[Read] =
    // RFC 9846 7.1's labels are ASCII, and one character outside it would be written as '?', so two
    // labels would derive one key; labels are protocols' constants, so it is a programmer error.
    require(label.forall(_ < 0x80), "an HKDF label is ASCII (RFC 9846 7.1)")
    val full = ("tls13 " + label).getBytes("US-ASCII").nn
    require(full.length <= 255 && context.length <= 255, "expand-label bounds")
    val out = new Array[Byte](4 + full.length + context.length)
    val s = Slice.of(out)
    s.writeBE[Short](0, length.toShort)
    out(2) = full.length.toByte
    val _ = Slice.of(full).copyInto(s.drop(3))
    out(3 + full.length) = context.length.toByte
    val _ = context.copyInto(s.drop(4 + full.length))
    s
end HKDF

/** PBKDF2 (RFC 8018) over HMAC: SCRAM's `Hi` and legacy formats; never new password storage, which
  * kufuli-password owns. Composed over HMAC where a back end's own PBKDF2 cannot take a byte password.
  */
object PBKDF2:
  // `derive`'s overloads sit in a given because, as extensions of `PBKDF2` itself, they do not resolve (Scala 3.9.0);
  // they move onto `PBKDF2` once a release resolves them there.
  /** PBKDF2's direct forms: `derive` by a length or by a key's spec. */
  sealed trait Direct
  given direct: Direct:
    extension (p: PBKDF2.type)
      /** Derived octets in a buffer the caller owns and wipes: SCRAM's salted password, a format's octets. */
      def derive(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
        KDF
      ): Slice[Write] =
        Slice.of(PBKDF2.octets(hash, password, salt, iterations, length))
      /** A key of `as`'s algorithm, its octets never the caller's to hold or wipe: a key a counterparty's format derives
        * from a passphrase (PKCS#5).
        */
      def derive[A <: AeadAlgorithm](hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, as: AeadSpec[A])(using
        KDF
      ): SecretKey[A] =
        SecretKey.adopt(PBKDF2.octets(hash, password, salt, iterations, as.keyLength))
      def derive[H <: HashAlgorithm](hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, as: MacSpec[H])(using
        KDF
      ): SecretKey[HMAC[H]] =
        SecretKey.adopt(PBKDF2.octets(hash, password, salt, iterations, as.hash.length))
      def derive[W <: WrapAlgorithm](hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, as: WrapSpec[W])(using
        KDF
      ): SecretKey[W] =
        SecretKey.adopt(PBKDF2.octets(hash, password, salt, iterations, as.keyLength))
  end direct
  private def octets(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    k: KDF
  ): Array[Byte] =
    check(hash, iterations, length)
    k.pbkdf2(hash, password, salt, iterations, length)
  // At least one iteration and one to 255 hash blocks of output, a programmer's error to pass: the one check for the
  // direct and effect tiers, run before any back end is handed the work.
  private[kufuli] def check(hash: HashSpec[? <: SHA2 | SHA1], iterations: Int, length: Int): Unit =
    require(iterations >= 1 && length > 0 && length <= 255 * hash.length, "PBKDF2 parameters")
