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
import world.quantity.Measure

import kufuli.*
import kufuli.password.*
import kufuli.tests.support.*

class EscrowSuite extends munit.FunSuite:

  private val nonce = got(Nonce.parse(AES256GCM)(Slice.of(new Array[Byte](12))))
  // Two keys are the same key when they seal one message under one nonce alike.
  private def sameKey(a: SecretKey[AES256GCM], b: SecretKey[AES256GCM]): Boolean =
    a.encrypt(nonce, bytes(""), bytes("root")).toSlice.contentEquals(b.encrypt(nonce, bytes(""), bytes("root")).toSlice)
  // The organisation's side: its share, opened with its key pair.
  private def organisationShare(record: Escrow.Record, organisation: KeyPair[X25519]): Slice[boilerplate.Write] =
    got(Escrow.openShare(record, organisation))

  test("a root split between a keeper and an organisation is recovered from both shares") {
    val root = AES256GCM.generate()
    val keeper = HMAC(SHA256).generate()
    val organisation = X25519.generate()
    val record = Escrow.split(root, keeper, organisation.publicKey)
    val recovered = got(Escrow.recover(record, keeper, organisationShare(record, organisation), AES256GCM))
    assert(sameKey(root, recovered))
  }

  test("a wrong keeper's share and a wrong organisation's share are each AuthFailed") {
    val root = AES256GCM.generate()
    val keeper = HMAC(SHA256).generate()
    val organisation = X25519.generate()
    val record = Escrow.split(root, keeper, organisation.publicKey)
    val share = organisationShare(record, organisation)
    assertEquals(Escrow.recover(record, HMAC(SHA256).generate(), share, AES256GCM).map(_ => ()), Left(AuthFailed))
    assertEquals(Escrow.recover(record, keeper, Slice.of(new Array[Byte](32)), AES256GCM).map(_ => ()), Left(AuthFailed))
  }

  test("a keeper's share derived from the keeper's words recovers the root when derived again, and other words do not") {
    val salt = bytes("escrow keeper salt")
    val params = got(Argon2Params.of(Measure.Mebibyte(19), 2, 1))
    val root = AES256GCM.generate()
    val organisation = X25519.generate()
    val keeper = got(Argon2.deriveKey(HMAC(SHA256))(bytes("correct horse battery staple"), salt, params))
    val record = Escrow.split(root, keeper, organisation.publicKey)
    val again = got(Argon2.deriveKey(HMAC(SHA256))(bytes("correct horse battery staple"), salt, params))
    assert(sameKey(root, got(Escrow.recover(record, again, organisationShare(record, organisation), AES256GCM))))
    val other = got(Argon2.deriveKey(HMAC(SHA256))(bytes("correct horse battery stapler"), salt, params))
    assertEquals(Escrow.recover(record, other, organisationShare(record, organisation), AES256GCM).map(_ => ()), Left(AuthFailed))
  }
  test("a root split to a P-256 organisation key is recovered through its share, which no X25519 organisation key opens") {
    val root = AES256GCM.generate()
    val keeper = HMAC(SHA256).generate()
    val organisation = KeyType.generate(P256)()
    val record = Escrow.split(root, keeper, organisation.publicKey)
    assert(sameKey(root, got(Escrow.openShare(record, organisation).flatMap(Escrow.recover(record, keeper, _, AES256GCM)))))
    assert(Escrow.openShare(record, X25519.generate()).isLeft)
  }
end EscrowSuite
