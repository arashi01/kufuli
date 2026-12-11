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
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

/** Where the back end derives a public key from a private one, the seed's key derives the vector's. */
class DerivesPublicSuite extends munit.FunSuite:

  test("RFC 8032 TEST 1's and RFC 7748 6.1's seeds derive their public keys") {
    assertEquals(hexOf(got(PrivateKey.of(Ed25519)(hex(ed25519_secret))).publicKey().raw.toSlice), ed25519_public)
    assertEquals(hexOf(got(PrivateKey.of(X25519)(hex(x25519_alicePrivate))).publicKey().raw.toSlice), x25519_alicePublic)
  }

  test("Wycheproof's ML-DSA-65 and ML-KEM-768 seeds derive their public keys") {
    assertEquals(hexOf(got(PrivateKey.of(MLDSA65)(hex(mldsa65_seed))).publicKey().raw.toSlice), mldsa65_public)
    assertEquals(hexOf(got(PrivateKey.of(MLKEM768)(hex(mlkem768_seed))).publicKey().raw.toSlice), mlkem768_ek)
  }

  test("a generated key's derived public key verifies its signature and equals the generated one") {
    val pair = P256.generate()
    val derived = pair.privateKey.publicKey()
    assertEquals(derived.spki, pair.publicKey.spki)
    assertEquals(derived.verify(bytes("m"), pair.privateKey.sign(bytes("m"))), Right(()))
  }
end DerivesPublicSuite
