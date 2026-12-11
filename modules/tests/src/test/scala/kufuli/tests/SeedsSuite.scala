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

import boilerplate.Slice

import kufuli.*
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

/** A key a seed determines enters by its seed, the seed's length the evidence of its key type. */
class SeedsSuite extends munit.FunSuite:

  test("RFC 8032 TEST 1: the seed's Ed25519 key signs the empty message to the vector, and the vector verifies") {
    val key = got(PrivateKey.of(Ed25519)(hex(ed25519_secret)))
    assertEquals(hexOf(key.sign(Slice.of(Array.emptyByteArray)).toSlice), ed25519_signature)
    val public = got(PublicKey.parse(Ed25519)(Raw(hex(ed25519_public))))
    assertEquals(public.verify(Slice.of(Array.emptyByteArray), got(Signature.parse(Ed25519)(hex(ed25519_signature)))), Right(()))
  }

  test("RFC 7748 6.1: Alice's and Bob's seeded X25519 keys each agree to K with the other's public key") {
    val alice = got(PrivateKey.of(X25519)(hex(x25519_alicePrivate)))
    val bob = got(PrivateKey.of(X25519)(hex(x25519_bobPrivate)))
    assertEquals(alice.agree(got(PublicKey.parse(X25519)(Raw(hex(x25519_bobPublic))))).use(hexOf), x25519_shared)
    assertEquals(bob.agree(got(PublicKey.parse(X25519)(Raw(hex(x25519_alicePublic))))).use(hexOf), x25519_shared)
  }

  test("Wycheproof ML-KEM-768: the seed's key decapsulates the vector's ciphertext to K") {
    val key = got(PrivateKey.of(MLKEM768)(hex(mlkem768_seed)))
    assertEquals(key.decapsulate(got(KemCiphertext.parse(MLKEM768)(hex(mlkem768_c)))).use(hexOf), mlkem768_K)
  }

  test("Wycheproof ML-DSA-65: the seed's key signs for the vector's public key") {
    val key = got(PrivateKey.of(MLDSA65)(hex(mldsa65_seed)))
    val public = got(PublicKey.parse(MLDSA65)(Raw(hex(mldsa65_public))))
    assertEquals(public.verify(bytes("m"), key.sign(bytes("m"))), Right(()))
  }

  test("a seed of the wrong length is WrongLength, naming the family's seed length") {
    assertEquals(PrivateKey.of(Ed25519)(bytes("short")).map(_ => ()), Left(InvalidKey.WrongLength(32, 5)))
    assertEquals(PrivateKey.of(MLKEM768)(Slice.of(new Array[Byte](32))).map(_ => ()), Left(InvalidKey.WrongLength(64, 32)))
  }
end SeedsSuite
