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

// Argon2id holds a thread for its whole cost, so every form here is `IO.blocking`.

/** The password module's effect tier, selected by `import kufuli.password.effect.given`. */
sealed trait PasswordEffectTier

given tier: PasswordEffectTier:
  extension (p: Password.type)
    def hash(password: Slice[Read], params: Argon2Params)(using Argon2, Random): UEff[PasswordHash] =
      Eff.suspendBlocking(Password.hash(Password)(password, params))
    def verify(password: Slice[Read], stored: PasswordHash, policy: Argon2Params)(using Argon2): UEff[PasswordCheck] =
      Eff.suspendBlocking(Password.verify(Password)(password, stored, policy))
  extension (h: ImportedHash)
    @targetName("verifyImported")
    def verify(password: Slice[Read], policy: Argon2Params)(using ImportedHash.Legacy, KDF): Eff[UnsupportedHash.type, PasswordCheck] =
      Eff.blocking(ImportedHash.verify(h)(password, policy))
  extension (door: Argon2.type)
    def deriveKey[A <: AeadAlgorithm](as: AeadSpec[A])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[A]] =
      Eff.blocking(Argon2.deriveKey(Argon2)(as)(words, salt, params))
    @targetName("deriveMacKey")
    def deriveKey[H <: HashAlgorithm](as: MacSpec[H])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[HMAC[H]]] =
      Eff.blocking(Argon2.deriveKey(Argon2)(as)(words, salt, params))
    @targetName("deriveWrapKey")
    def deriveKey[W <: WrapAlgorithm](as: WrapSpec[W])(words: Slice[Read], salt: Slice[Read], params: Argon2Params)(using
      Argon2): Eff[InvalidParams.type, SecretKey[W]] =
      Eff.blocking(Argon2.deriveKey(Argon2)(as)(words, salt, params))
  end extension
end tier
