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

import kufuli.*
import kufuli.tests.support.*

/** The aws-lc back end's own cases. */
class NativeSuite extends munit.FunSuite:

  test("OAEP over SHA-256 with MGF1 over SHA-1 opens what it seals, and is refused under plain OAEP over SHA-256") {
    val pair = RSA.generate(RSA.bits(2048))
    val ciphertext = pair.publicKey.encrypt(bytes("a submission key"), OAEP.Split(SHA256, SHA1))
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, OAEP.Split(SHA256, SHA1)).map(same(_, bytes("a submission key"))), Right(true))
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, OAEP(SHA256)).map(_ => ()), Left(AuthFailed))
  }
