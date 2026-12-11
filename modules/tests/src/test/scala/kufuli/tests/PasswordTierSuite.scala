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
package kufuli.tests

import java.util.concurrent.atomic.AtomicReference

import boilerplate.effect.*
import cats.effect.IO
import world.quantity.Measure

import kufuli.*
import kufuli.password.*
import kufuli.password.effect.given
import kufuli.tests.support.*

/** The password module's effect tier: one import selects the same names returning `Eff`, with the
  * same results.
  */
class PasswordTierSuite extends munit.CatsEffectSuite:

  private val reference = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
  private val light = got(Argon2Params.of(Measure.Kibibyte(512), 1, 1))

  test("the effect forms give the direct forms' results") {
    val stored = got(PasswordHash.parse(reference))
    val salt = bytes("salt-salt")
    for
      checked <- Password.verify(bytes("password"), stored, Argon2Params.default).absolve
      imported <- got(ImportedHash.parse("pbkdf2_sha1$4096$seasalt42$PnErcM0s760FJwgUeRAzzV6M67s="))
                    .verify(bytes("correct horse battery staple"), light)
                    .either
                    .absolve
      key <- Argon2.deriveKey(HMAC(SHA256))(bytes("words"), salt, light).either.absolve
    yield
      assertEquals(checked, PasswordCheck.Verified(Some(Argon2Params.default)))
      assertEquals(imported, Right(PasswordCheck.Verified(Some(light))))
      val direct = got(Argon2.deriveKey(Argon2)(HMAC(SHA256))(bytes("words"), salt, light))
      assertEquals(key.map(k => direct.verify(bytes("m"), k.tag(bytes("m")))), Right(Right(())))
    end for
  }

  test(
    "each tier reads what the other wrote: an effect hash verifies directly and the reverse, and every effect form gives the direct result"
  ) {
    val cost = got(Argon2Params.of(Measure.Mebibyte(19), 2, 1))
    val words = bytes("correct horse battery staple")
    val salt = bytes("escrow salt, stored with the record")
    val django = got(ImportedHash.parse("pbkdf2_sha256$600000$seasalt42$3vG9RU54E+2DrR6zGvo+tlqukUdyX/OQFDNj+NrxJyA="))
    val bcrypt = got(ImportedHash.parse("$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."))
    val direct = Password.hash(Password)(words, cost)
    for
      viaEffect <- Password.hash(words, cost)
      directRead <- Password.verify(words, direct, cost)
      wrong <- Password.verify(bytes("wrong"), direct, cost)
      key <- Argon2.deriveKey(HMAC(SHA256))(words, salt, cost).either
      short <- Argon2.deriveKey(HMAC(SHA256))(words, bytes("short"), cost).either
      imported <- django.verify(words, Argon2Params.default).either
      importedWrong <- django.verify(bytes("wrong"), Argon2Params.default).either
      legacy <- bcrypt.verify(bytes(""), Argon2Params.default).either
    yield
      assertEquals(Password.verify(Password)(words, viaEffect, cost), PasswordCheck.Verified(None))
      assertEquals((directRead, wrong), (PasswordCheck.Verified(None), PasswordCheck.Rejected))
      val reference = got(Argon2.deriveKey(Argon2)(HMAC(SHA256))(words, salt, cost))
      assertEquals(key.map(k => k.verify(bytes("m"), reference.tag(bytes("m")))), Right(Right(())))
      assertEquals(short.map(_ => ()), Left(InvalidParams))
      assertEquals((imported, importedWrong), (Right(PasswordCheck.Verified(Some(Argon2Params.default))), Right(PasswordCheck.Rejected)))
      assertEquals(legacy,
                   if TestPlatform.bcryptServed then Right(PasswordCheck.Verified(Some(Argon2Params.default))) else Left(UnsupportedHash)
      )
    end for
  }

  test("deriveKey's effect form runs on the blocking pool") {
    TestPlatform.blockingPool.fold(IO.unit) { onBlockingPool =>
      val seen = AtomicReference[String]("")
      given Argon2 = PasswordProbe.recordingArgon2(seen)
      (IO.cede *> IO.delay(Thread.currentThread().getName)).flatMap { before =>
        Argon2.deriveKey(HMAC(SHA256))(bytes("words"), bytes("salt-salt"), light).either.absolve.map { _ =>
          assert(onBlockingPool(seen.get) && seen.get != before, s"derived on ${seen.get}, after $before")
        }
      }
    }
  }
end PasswordTierSuite
