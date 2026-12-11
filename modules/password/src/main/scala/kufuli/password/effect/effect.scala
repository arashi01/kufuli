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
package kufuli.password.effect

import scala.annotation.targetName

import boilerplate.Read
import boilerplate.Slice
import boilerplate.effect.Eff
import boilerplate.effect.UEff

import kufuli.*
import kufuli.password.*

// Argon2id holds a thread for its whole cost, tens to hundreds of milliseconds by design, so each form runs it off the
// thread that serves the program: cats-effect's blocking pool on the JVM and Native, libuv's pool on Node. Everything
// around that call runs as the direct form runs it.

// Where the module's work that holds a thread runs: each platform's `OffloadPlatform`. Each form
// computes everything else - the salt, the stored string's parse, the comparison, the key's
// adoption - as the direct form does.
private[effect] object Offload extends OffloadPlatform:
  def pbkdf2(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    KDF
  ): UEff[Array[Byte]] =
    Eff.suspend(PBKDF2.check(hash, iterations, length)).flatMap(_ => octets(hash, password, salt, iterations, length))

// The blocking pool's forms: the JVM's and Native's `OffloadPlatform`.
private[effect] trait OffloadBlocking:
  def argon2(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int)(using a: Argon2): UEff[Array[Byte]] =
    Eff.suspendBlocking(a.hash(password, salt, params, length))
  def bcrypt(password: Slice[Read], stored: String)(using l: ImportedHash.Legacy): UEff[Option[Boolean]] =
    Eff.suspendBlocking(l.bcrypt(password, stored))
  protected def octets(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    k: KDF
  ): UEff[Array[Byte]] =
    Eff.suspendBlocking(k.pbkdf2(hash, password, salt, iterations, length))

/** The password module's effect tier, selected by `import kufuli.password.effect.given`. */
sealed trait PasswordEffectTier

given tier: PasswordEffectTier:
  extension (p: Password.type)
    def hash(password: Slice[Read], params: Argon2Params)(using Argon2, Random): UEff[PasswordHash] =
      Eff
        .suspend(Password.salted())
        .flatMap(salt => Offload.argon2(password, Slice.of(salt), params, 32).map(Password.emitted(params, salt, _)))
    def verify(password: Slice[Read], stored: PasswordHash, policy: Argon2Params)(using Argon2): UEff[PasswordCheck] =
      Eff.suspend(Password.read(stored)).flatMap { parsed =>
        Offload.argon2(password, Slice.of(parsed.salt), parsed.params, parsed.hash.length).map(Password.judged(parsed, _, policy))
      }
  extension (h: ImportedHash)
    @targetName("verifyImported")
    def verify(password: Slice[Read], policy: Argon2Params)(using ImportedHash.Legacy, KDF): Eff[UnsupportedHash.type, PasswordCheck] =
      val matched: Eff[UnsupportedHash.type, Option[Boolean]] = h match
        case ImportedHash.BCrypt(stored)                      => Offload.bcrypt(password, stored)
        case ImportedHash.DjangoPBKDF2(hash, n, salt, digest) =>
          Offload
            .pbkdf2(hash, password, Slice.of(salt.getBytes("UTF-8").nn), n, digest.length)
            .map(d => Some(ImportedHash.compared(Slice.of(d), digest)))
      matched.flatMap(m => Eff.from(ImportedHash.outcome(m, policy)))
  extension (door: Argon2.type)
    def deriveKey[A <: AeadAlgorithm](as: AeadSpec[A])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[A]] =
      derived(words, salt, params, as.keyLength)(SecretKey.of(as))
    @targetName("deriveMacKey")
    def deriveKey[H <: HashAlgorithm](as: MacSpec[H])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[HMAC[H]]] =
      derived(words, salt, params, as.hash.length)(SecretKey.of(as))
    @targetName("deriveWrapKey")
    def deriveKey[W <: WrapAlgorithm](as: WrapSpec[W])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[W]] =
      derived(words, salt, params, as.keyLength)(SecretKey.of(as))
  end extension
  private def derived[K](words: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int)(make: Slice[Read] => Either[InvalidKey, K])(
    using Argon2): Eff[InvalidParams.type, K] =
    if !Argon2.saltValid(salt) then Eff.from(Left(InvalidParams))
    else Offload.argon2(words, salt, params, length).map(Argon2.keyed(_)(make))
end tier
