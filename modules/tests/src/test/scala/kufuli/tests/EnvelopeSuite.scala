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

import scala.util.Try

import boilerplate.Slice
import world.quantity.Measure

import kufuli.*
import kufuli.password.*
import kufuli.tests.support.*

class EnvelopeSuite extends munit.FunSuite:

  private val passphrase = bytes("password")
  private val salt = Slice.of(Array.fill[Byte](16)(0x02))
  private val params = got(Argon2Params.of(Measure.Kibibyte(512), 3, 1))
  private val declaration = bytes("secret:billing/api-token")

  test("a passphrase-derived key is OpenSSL 3.5's Argon2id vector on every platform") {
    // The tag is HMAC-SHA-256 over "kufuli-derive-kat" under the key OpenSSL 3.5 derives from these inputs
    // (cc9ddc55...ed52170), computed apart from kufuli.
    val key = got(Argon2.deriveKey(HMAC(SHA256))(passphrase, salt, params))
    assertEquals(hexOf(key.tag(bytes("kufuli-derive-kat")).bytes.toSlice),
                 "e65a2d72f6b62a35a9436b88e77d3c7634cd0e0e92440c9f79e587149c267d13"
    )
  }

  test("an envelope opens after a restart re-derives its root, and the declaration's AAD detects a swap") {
    val root = got(Argon2.deriveKey(AES256KW)(passphrase, salt, params))
    val dataKey = AES256GCM.generate()
    val wrapped = got(root.wrap(dataKey))
    val box = dataKey.seal(bytes("db-password-value"), declaration)
    val again = got(Argon2.deriveKey(AES256KW)(passphrase, salt, params))
    val unwrapped = got(again.unwrap(wrapped.toSlice, AES256GCM))
    assertEquals(unwrapped.open(box, declaration).map(same(_, bytes("db-password-value"))), Right(true))
    assertEquals(unwrapped.open(box, bytes("secret:other/declaration")).map(_ => ()), Left(AuthFailed))
  }

  test("a wrong passphrase derives a root that refuses the wrapped key") {
    val wrapped = got(got(Argon2.deriveKey(AES256KW)(passphrase, salt, params)).wrap(AES256GCM.generate()))
    val other = got(Argon2.deriveKey(AES256KW)(bytes("not the passphrase"), salt, params))
    assert(other.unwrap(wrapped.toSlice, AES256GCM).isLeft)
  }

  test("a salt under libargon2's 8-byte floor is InvalidParams on every door, and 8 bytes derive") {
    val short = Slice.of(Array.fill[Byte](7)(0x02))
    assertEquals(Argon2.deriveKey(AES256KW)(passphrase, short, params).map(_ => ()), Left(InvalidParams))
    assertEquals(Argon2.deriveKey(AES256GCM)(passphrase, short, params).map(_ => ()), Left(InvalidParams))
    assertEquals(Argon2.deriveKey(HMAC(SHA256))(passphrase, short, params).map(_ => ()), Left(InvalidParams))
    assert(Argon2.deriveKey(AES256KW)(passphrase, Slice.of(Array.fill[Byte](8)(0x02)), params).isRight)
  }

  test("a module given an authenticator tags through it, and after the key's destroy the authenticator raises") {
    val key = got(SecretKey.of(HMAC(SHA256))(Slice.of(Array.tabulate[Byte](32)(i => (i * 5).toByte))))
    val tag = key.authenticator().tag(bytes("audit-line"))
    assertEquals(key.verify(bytes("audit-line"), tag), Right(()))
    key.destroy()
    assert(Try(key.authenticator().tag(bytes("late"))).isFailure)
  }
end EnvelopeSuite
