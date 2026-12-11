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

import kufuli.*
import kufuli.tests.support.*

/** A key is the back end's object, held: destroyed once, refused after, printed as nothing. */
class HandlesSuite extends munit.FunSuite:

  test("a use after destroy raises, and a second destroy neither raises nor revives the key") {
    val doomed = Ed25519.generate()
    doomed.privateKey.destroy()
    assert(Try(doomed.privateKey.sign(bytes("x"))).isFailure)
    assert(Try(doomed.privateKey.destroy()).isSuccess)
    assert(Try(doomed.privateKey.sign(bytes("x"))).isFailure)
  }

  test("a secret key used after destroy raises") {
    val secret = AES256GCM.generate()
    secret.destroy()
    assert(Try(secret.seal(bytes("x"), bytes(""))).isFailure)
  }

  test("a key prints no material, only a fixed redaction") {
    val secret = got(SecretKey.of(AES256GCM)(Slice.of(Array.fill[Byte](32)(0x41))))
    val pair = Ed25519.generate()
    for printed <- List(secret.toString, pair.publicKey.toString, pair.privateKey.toString) do assertEquals(printed, "Held(<key>)")
  }

  test("a shared secret prints its length only") {
    val shared = X25519.generate().privateKey.agree(X25519.generate().publicKey)
    assertEquals(shared.toString, "Secret(32 bytes)")
  }

  test("a secret key copies the caller's buffer: wiping the buffer leaves the key working") {
    val raw = Array.fill[Byte](32)(7)
    val key = got(SecretKey.of(AES256GCM)(Slice.of(raw)))
    val box = key.seal(bytes("v"), bytes(""))
    java.util.Arrays.fill(raw, 0.toByte)
    assertEquals(key.open(box, bytes("")).map(same(_, bytes("v"))), Right(true))
  }

  test("a prepared signer refuses once its key is destroyed") {
    val pair = Ed25519.generate()
    val signer = pair.privateKey.signer()
    pair.privateKey.destroy()
    assert(Try(signer.sign(bytes("x"))).isFailure)
  }

  test("a PKCS#8 document can be erased, after which reading it raises") {
    val der = got(Ed25519.generate().privateKey.pkcs8)
    assert(der.use(_.length) > 0)
    der.wipe()
    assert(Try(der.use(_.toArray)).isFailure)
  }
end HandlesSuite
