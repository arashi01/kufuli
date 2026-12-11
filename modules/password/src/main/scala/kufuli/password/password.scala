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
package kufuli.password

import scala.annotation.internal.sharable
import scala.annotation.targetName

import boilerplate.Read
import boilerplate.Slice
import boilerplate.TypedError
import boilerplate.Write
import boilerplate.codec
import boilerplate.codec.Base64Unpadded
import world.quantity.Kind
import world.quantity.Measure
import world.quantity.Quantity

import kufuli.*

sealed abstract class PasswordError(message: String) extends TypedError(message, None)
case object InvalidParams extends PasswordError("Argon2 parameters out of bounds")
case object MalformedHash extends PasswordError("not a stored hash kufuli reads")
case object UnsupportedHash extends PasswordError("this stored hash's scheme has no back end here")

/** Argon2 cost; `memory` reads back in kibibytes, the unit the primitive counts in. */
final case class Argon2Params private (memory: Quantity[Kind.Data], iterations: Int, parallelism: Int) derives CanEqual
object Argon2Params:
  // A world Quantity is immutable; the reentrancy check flags BigInt's lazily cached field, an idempotent write.
  /** Above RFC 9106's 2 GiB first recommendation. */
  @sharable val maximumMemory: Quantity[Kind.Data] = Measure.Gibibyte(4)

  /** Two orders above the most passes any published default or guidance asks for (5), so a stored
    * string cannot make one verification cost more.
    */
  val maximumIterations: Int = 1024

  private val maximumKib: Long = maximumMemory.in(Measure.Kibibyte).amount.numerator.toLong

  def of(memory: Quantity[Kind.Data], iterations: Int, parallelism: Int): Either[InvalidParams.type, Argon2Params] =
    val kib = memory.in(Measure.Kibibyte)
    kib.amount.whole
      .filter(k => k >= BigInt(8L * parallelism) && k <= BigInt(maximumKib))
      .filter(_ => iterations >= 1 && iterations <= maximumIterations && parallelism >= 1 && parallelism <= 255)
      .map(_ => Argon2Params(kib, iterations, parallelism))
      .toRight(InvalidParams)

  /** RFC 9106's second recommendation: 64 MiB, 3 passes, 4 lanes. */
  @sharable val default: Argon2Params = Argon2Params(Measure.Kibibyte(65536), 3, 4)

  extension (p: Argon2Params) private[password] def kib: Int = p.memory.amount.numerator.toInt
end Argon2Params

// `Argon2Offload` is each platform's: on Node it carries node:crypto's asynchronous form, which the effect tier runs
// through; on the JVM and Native it is empty.
/** The back end's memory-hard primitive. */
@annotation.implicitNotFound("Argon2 is not provided by this kufuli back end")
trait Argon2 extends Argon2Offload:
  // An RFC 9106 tag of one length is not a prefix of a longer one, so the length reaches the primitive.
  private[password] def hash(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int): Array[Byte]

object Argon2 extends Argon2Platform:
  private def derive[K](words: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int)(make: Slice[Read] => Either[InvalidKey, K])(
    using a: Argon2): Either[InvalidParams.type, K] =
    if !saltValid(salt) then Left(InvalidParams)
    else Right(keyed(a.hash(words, salt, params, length))(make))
  // The steps around the memory-hard call, shared by the direct and effect tiers. RFC 9106 3.1: a salt of at least
  // 8 bytes.
  private[password] def saltValid(salt: Slice[Read]): Boolean = salt.length >= Phc.minimumSaltBytes
  private[password] def keyed[K](octets: Array[Byte])(make: Slice[Read] => Either[InvalidKey, K]): K =
    try demand(make(Slice.of(octets)))
    finally Slice.of(octets).wipe()

  extension (door: Argon2.type)
    /** A key from a person's words, of the spec's length: a passphrase-derived root, an escrow
      * keeper's share. The salt is stored beside what the key protects, at least 8 bytes; the same
      * words, salt and cost give the same key on every platform.
      */
    def deriveKey[A <: AeadAlgorithm](as: AeadSpec[A])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Either[InvalidParams.type, SecretKey[A]] =
      derive(words, salt, params, as.keyLength)(SecretKey.of(as))
    @targetName("deriveMacKey")
    def deriveKey[H <: HashAlgorithm](as: MacSpec[H])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Either[InvalidParams.type, SecretKey[HMAC[H]]] =
      derive(words, salt, params, as.hash.length)(SecretKey.of(as))
    @targetName("deriveWrapKey")
    def deriveKey[W <: WrapAlgorithm](as: WrapSpec[W])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Either[InvalidParams.type, SecretKey[W]] =
      derive(words, salt, params, as.keyLength)(SecretKey.of(as))
  end extension
end Argon2

/** A stored PHC string, `$argon2id$v=19$m=..,t=..,p=..$salt$hash`. */
opaque type PasswordHash = String
object PasswordHash:
  private[password] def adopt(s: String): PasswordHash = s

  /** Reads a stored column; corruption is refused here, never inside `verify`. The text names the
    * cost `verify` recomputes at, so whoever supplies it chooses what a verification spends: no
    * `ValueCodec` exists for this type, and this door is the deliberate act that takes such text
    * from outside the deployment.
    */
  def parse(stored: String): Either[MalformedHash.type, PasswordHash] = Phc.read(stored).map(_ => stored)

  extension (h: PasswordHash) def value: String = h
  given canEqual: CanEqual[PasswordHash, PasswordHash] = CanEqual.derived
end PasswordHash

enum PasswordCheck derives CanEqual:
  case Rejected

  /** `rehash` names the policy to store under when the stored hash is weaker than it, or not
    * Argon2id.
    */
  case Verified(rehash: Option[Argon2Params])

// One spelling per stored value: a column read two ways could be replayed past a check keyed on its text.
private[password] object Phc:
  // libargon2's ARGON2_MIN_SALT_LENGTH: no conformant hasher wrote a shorter salt, so a column with one was tampered.
  val minimumSaltBytes: Int = 8
  // The tag is the comparison's whole strength: under 16 octets a guess matches too often.
  val minimumTagBytes: Int = 16

  final case class Parsed(params: Argon2Params, salt: Array[Byte], hash: Array[Byte])

  // `split` drops trailing empty fields, so a column ending in `$` would otherwise read as the column without it.
  def read(s: String): Either[MalformedHash.type, Parsed] =
    if s.endsWith("$") then Left(MalformedHash)
    else
      s.split('$') match
        case Array("", "argon2id", "v=19", cost, salt, hash) =>
          (for
            params <- costOf(cost)
            sb <- Base64Unpadded.decode(salt).toOption.filter(_.length >= minimumSaltBytes)
            hb <- Base64Unpadded.decode(hash).toOption.filter(_.length >= minimumTagBytes)
          yield Parsed(params, sb, hb)).toRight(MalformedHash)
        case _ => Left(MalformedHash)

  // The three parameters in the order the reference emits them, each a canonical decimal.
  private def costOf(text: String): Option[Argon2Params] =
    if text.endsWith(",") then None
    else
      text.split(',') match
        case Array(s"m=$m", s"t=$t", s"p=$p") =>
          for
            mm <- decimal(m)
            tt <- decimal(t)
            pp <- decimal(p)
            params <- Argon2Params.of(Measure.Kibibyte(mm), tt, pp).toOption
          yield params
        case _ => None

  private def decimal(text: String): Option[Int] = if text.length > 1 && text.charAt(0) == '0' then None else codec.ASCII.uint(text)

  def emit(p: Argon2Params, salt: Array[Byte], hash: Array[Byte]): String =
    s"$$argon2id$$v=19$$m=${p.kib},t=${p.iterations},p=${p.parallelism}$$${Base64Unpadded.encode(salt)}$$${Base64Unpadded.encode(hash)}"
end Phc

object Password:
  extension (p: Password.type)
    /** Argon2id under `params` with a fresh 16-byte salt and a 32-byte tag, as the PHC string to
      * store.
      */
    def hash(password: Slice[Read], params: Argon2Params)(using a: Argon2, r: Random): PasswordHash =
      val salt = salted()
      emitted(params, salt, a.hash(password, Slice.of(salt), params, 32))

    /** Recomputes under the stored cost and compares in constant time. */
    def verify(password: Slice[Read], stored: PasswordHash, policy: Argon2Params)(using a: Argon2): PasswordCheck =
      val parsed = read(stored)
      judged(parsed, a.hash(password, Slice.of(parsed.salt), parsed.params, parsed.hash.length), policy)
  end extension

  // The steps around the memory-hard call, shared by the direct and effect tiers.
  private[password] def salted()(using Random): Array[Byte] = Random.bytes(16).toSlice.toArray
  private[password] def emitted(params: Argon2Params, salt: Array[Byte], hash: Array[Byte]): PasswordHash =
    PasswordHash.adopt(Phc.emit(params, salt, hash))
  // Every PasswordHash was read at its door, so a failure here is a broken invariant, raised.
  private[password] def read(stored: PasswordHash): Phc.Parsed = demand(Phc.read(stored.value))
  private[password] def judged(parsed: Phc.Parsed, computed: Array[Byte], policy: Argon2Params): PasswordCheck =
    if !Slice.of(computed).constantTimeEquals(Slice.of(parsed.hash)) then PasswordCheck.Rejected
    else
      val cost = parsed.params
      val weaker = cost.kib < policy.kib || cost.iterations < policy.iterations || cost.parallelism < policy.parallelism
      PasswordCheck.Verified(Option.when(weaker)(policy))
end Password

/** A hash imported from another system, verified once at login and then replaced: kufuli never
  * writes one, and a value exists only through `parse`.
  */
sealed abstract class ImportedHash
object ImportedHash:
  // $2a$, $2b$, $2y$: Spring, Rails, Laravel, WordPress, Auth0.
  final private[password] case class BCrypt(stored: String) extends ImportedHash
  // Django's `pbkdf2_sha256` and `pbkdf2_sha1`: the salt is the stored text's UTF-8, the digest the hash's length.
  final private[password] case class DjangoPBKDF2(hash: HashSpec[? <: SHA256 | SHA1], iterations: Int, salt: String, digest: Array[Byte])
      extends ImportedHash

  // OpenBSD's bcrypt takes a cost from 4 to 31. A compiled Pattern is immutable and safe across threads.
  @sharable private val bcryptForm = """\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}""".r

  def parse(stored: String): Either[MalformedHash.type, ImportedHash] =
    if bcryptForm.matches(stored) then Right(BCrypt(stored))
    else
      stored.split('$') match
        case Array(alg @ ("pbkdf2_sha256" | "pbkdf2_sha1"), it, salt, b64) =>
          val hash: HashSpec[? <: SHA256 | SHA1] = if alg == "pbkdf2_sha256" then SHA256 else SHA1
          (for
            n <- codec.ASCII.uint(it).filter(i => i >= 1 && i <= 10_000_000)
            d <- codec.Base64.decode(b64).toOption.filter(_.length == hash.length)
          yield DjangoPBKDF2(hash, n, salt, d)).toRight(MalformedHash)
        case _ => Left(MalformedHash)

  /** The imported schemes whose primitive no platform's cryptography has, on each platform: bcrypt
    * through BouncyCastle on the JVM, absent elsewhere, where a bcrypt hash verifies as
    * `UnsupportedHash`.
    */
  @annotation.implicitNotFound("imported-hash verification is not provided by this kufuli back end")
  trait Legacy:
    private[password] def bcrypt(password: Slice[Read], stored: String): Option[Boolean]
  object Legacy extends LegacyPlatform

  extension (h: ImportedHash)
    /** A match always recommends `policy`: an imported scheme is never kept. */
    def verify(password: Slice[Read], policy: Argon2Params)(using l: Legacy, k: KDF): Either[UnsupportedHash.type, PasswordCheck] =
      val matched: Option[Boolean] = h match
        case BCrypt(stored)                      => l.bcrypt(password, stored)
        case DjangoPBKDF2(hash, n, salt, digest) =>
          Some(compared(PBKDF2.derive(hash, password, Slice.of(salt.getBytes("UTF-8").nn), n, digest.length), digest))
      outcome(matched, policy)

  // The steps around the scheme's call, shared by the direct and effect tiers.
  private[password] def compared(derived: Slice[Write], digest: Array[Byte]): Boolean =
    try derived.constantTimeEquals(Slice.of(digest))
    finally derived.wipe()
  private[password] def outcome(matched: Option[Boolean], policy: Argon2Params): Either[UnsupportedHash.type, PasswordCheck] =
    matched.toRight(UnsupportedHash).map(m => if m then PasswordCheck.Verified(Some(policy)) else PasswordCheck.Rejected)
end ImportedHash
