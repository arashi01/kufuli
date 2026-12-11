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
import cats.effect.IO

import kufuli.*
import kufuli.password.*
import kufuli.tests.support.*

class EscrowSuite extends munit.CatsEffectSuite:

  private val nonce = got(Nonce.parse(AES256GCM)(Slice.of(new Array[Byte](12))))
  // Two keys are the same key when they seal one message under one nonce alike.
  private def sameKey(a: SecretKey[AES256GCM], b: SecretKey[AES256GCM]): Boolean =
    a.encrypt(nonce, bytes(""), bytes("root")).toSlice.contentEquals(b.encrypt(nonce, bytes(""), bytes("root")).toSlice)
  private val label = bytes("kufuli escrow v1")
  // The organisation's side: its share, sealed to its key under the escrow's label.
  private def organisationShare(record: Escrow.Record, organisation: KeyPair[X25519]): Slice[boilerplate.Write] =
    got(HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, organisation, record.organisationShare, label, label))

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

  test("a keeper's share derived from the keeper's words recovers the root when derived again") {
    val salt = bytes("escrow keeper salt")
    val params = Argon2Params.interactive
    val root = AES256GCM.generate()
    val organisation = X25519.generate()
    for
      keeper <- Argon2.deriveKey(bytes("correct horse battery staple"), salt, params, HMAC(SHA256)).absolve
      record = Escrow.split(root, keeper, organisation.publicKey)
      again <- Argon2.deriveKey(bytes("correct horse battery staple"), salt, params, HMAC(SHA256)).absolve
      recovered <-
        IO.fromEither(
          Escrow.recover(record, again, organisationShare(record, organisation), AES256GCM).left.map(e => AssertionError(String.valueOf(e)))
        )
    yield assert(sameKey(root, recovered))
  }

  // Every draw a split makes - the organisation's share, the salt, HPKE's ephemeral key - comes from this source, so a
  // split of fixed inputs is fixed bytes on every platform.
  test("a split under a fixed source is the pinned record on every platform, and opens") {
    given Random = Random.of { dst =>
      var i = 0 // scalafix:ok DisableSyntax.var; a counting source
      while i < dst.length do // scalafix:ok DisableSyntax.while
        dst(i) = (i * 13 + 5).toByte
        i += 1
    }
    val root = got(SecretKey.of(AES256GCM)(Slice.of(Array.tabulate[Byte](32)(i => i.toByte))))
    val keeper = got(SecretKey.of(HMAC(SHA256))(Slice.of(Array.tabulate[Byte](32)(i => (i + 100).toByte))))
    val organisation = KeyPair(
      got(PublicKey.parse(X25519)(Raw(hex(Vectors.x25519_alicePublic)))),
      got(PrivateKey.of(X25519)(hex(Vectors.x25519_alicePrivate)))
    )
    val record = Escrow.split(root, keeper, organisation.publicKey)
    val parts =
      List(record.salt, record.wrappedRoot, record.organisationShare.enc, record.organisationShare.ciphertext).map(b => hexOf(b.toSlice))
    assertEquals(parts, EscrowSuite.pinned)
    assert(sameKey(root, got(Escrow.recover(record, keeper, organisationShare(record, organisation), AES256GCM))))
  }
end EscrowSuite

object EscrowSuite:
  val pinned: List[String] = List(
    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98",
    "d65d7ce149e3df8826b1a03fca4d8490c0eadfb2f7c62c224e5c9cb5e7363fc2ab6ee8a666809201",
    "c25e8b84378b21071d603dfce3f947b162b6e715240344db0a18d99259a6de23",
    "7770caa6d9ffda47d32cd386bfd90f414507844068c0781000224968a8ac270cf2ff7d39d84fbca43cd129a5479291cc"
  )
