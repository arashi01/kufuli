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

import boilerplate.Bytes
import boilerplate.Slice

import kufuli.*
import kufuli.tests.support.*

/** Data protected for oneself: digests, MACs, the sealed box, keyrings and key wrapping. */
class ProtectSuite extends munit.FunSuite:

  private val aad = bytes("record-42")

  test("an incremental digest equals the one-shot digest, and a snapshot does not consume it") {
    val h = SHA256.hasher()
    h.update(bytes("a"))
    h.update(bytes("bc"))
    val snapshot = h.digest
    h.update(bytes("d"))
    assertEquals(snapshot, SHA256.digest(bytes("abc")))
    assertEquals(h.digest, SHA256.digest(bytes("abcd")))
    h.close()
    assert(Try(h.update(bytes("e"))).isFailure)
  }

  test("an empty HMAC key is refused") {
    assert(SecretKey.of(HMAC(SHA256))(Slice.of(Array.emptyByteArray)).isLeft)
  }

  test("an HMAC tag verifies, a changed message is rejected, and a prepared authenticator tags as the key does") {
    val key = HMAC(SHA256).generate()
    val tag = key.tag(bytes("Hi There"))
    assertEquals(key.verify(bytes("Hi There"), tag), Right(()))
    assertEquals(key.verify(bytes("Hi there"), tag), Left(SignatureRejected))
    val auth = key.authenticator()
    assertEquals(auth.verify(bytes("Hi There"), tag), Right(()))
    assertEquals(hexOf(auth.tag(bytes("x")).bytes.toSlice), hexOf(key.tag(bytes("x")).bytes.toSlice))
  }

  test("a sealed box opens to its plaintext under its identity and fails under another") {
    val key = AES256GCM.generate()
    val box = key.seal(bytes("secret value"), aad)
    assertEquals(key.open(box, aad).map(same(_, bytes("secret value"))), Right(true))
    assertEquals(key.open(box, bytes("record-43")), Left(AuthFailed))
  }

  test("a re-headed box does not open, and a stored box parses to an equal box") {
    val key = AES256GCM.generate()
    val box = key.seal(bytes("secret value"), aad)
    val reheaded = Bytes(Array[Byte](2, 0, 0, 0, 7) ++ box.toSlice.drop(1).toArray)
    assertEquals(SealedBox.parse(AES256GCM)(reheaded.toSlice).map(b => key.open(b, aad).isLeft), Right(true))
    assertEquals(SealedBox.parse(AES256GCM)(box.toSlice), Right(box))
  }

  test("a stored value too short to be a box is Malformed") {
    assert(SealedBox.parse(AES256GCM)(Slice.of(Array[Byte](1, 2, 3))).isLeft)
  }

  test("a rotated keyring opens old, legacy and new boxes; a duplicate id is refused; the old ring cannot open the new key's box") {
    val k1 = AES256GCM.generate()
    val k2 = AES256GCM.generate()
    val ring1 = got(Keyring.of(KeyId(1) -> k1))
    val old = ring1.seal(bytes("old"), aad)
    val legacy = k1.seal(bytes("legacy"), aad)
    val ring2 = got(ring1.rotated(KeyId(2) -> k2))
    val fresh = ring2.seal(bytes("new"), aad)
    for (box, text) <- List(old -> "old", legacy -> "legacy", fresh -> "new") do
      assertEquals(ring2.open(box, aad).map(same(_, bytes(text))), Right(true))
    assertEquals(ring2.rotated(KeyId(1) -> k1).map(_ => ()), Left(DuplicateKeyId))
    assertEquals(ring1.open(fresh, aad), Left(AuthFailed))
  }

  test("a MAC keyring verifies a tag its retired key issued") {
    val retired = HMAC(SHA256).generate()
    val tag = retired.tag(bytes("event"))
    val ring = got(got(Keyring.of(KeyId(1) -> retired)).rotated(KeyId(2) -> HMAC(SHA256).generate()))
    assertEquals(ring.verify(bytes("event"), tag), Right(()))
    assertEquals(ring.verify(bytes("event"), HMAC(SHA256).generate().tag(bytes("event"))), Left(SignatureRejected))
  }

  test("a wrapped key unwraps to a key that opens the original's box; another KEK fails; a wrong length is WrongLength") {
    val kek = AES256KWP.generate()
    val dataKey = AES256GCM.generate()
    val wrapped = got(kek.wrap(dataKey))
    val box = dataKey.seal(bytes("v"), aad)
    assertEquals(kek.unwrap(wrapped.toSlice, AES256GCM).flatMap(_.open(box, aad)).map(same(_, bytes("v"))), Right(true))
    assertEquals(AES256KWP.generate().unwrap(wrapped.toSlice, AES256GCM).map(_ => ()), Left(AuthFailed))
    assertEquals(kek.unwrap(wrapped.toSlice, AES128GCM).map(_ => ()), Left(InvalidKey.WrongLength(16, 32)))
  }

  test("AES-KW refuses a key that is not whole 8-byte blocks, which AES-KWP wraps") {
    val odd = got(SecretKey.of(HMAC(SHA256))(Slice.of(new Array[Byte](20))))
    assertEquals(AES256KW.generate().wrap(odd).map(_ => ()), Left(NotWrappable))
    assert(AES256KWP.generate().wrap(odd).isRight)
  }

  test("a shared secret derives a key that both parties hold") {
    val a = X25519.generate()
    val b = X25519.generate()
    val ka = a.privateKey.agree(b.publicKey).deriveKey(SHA256, bytes("salt"), bytes("info"), AES256GCM)
    val kb = b.privateKey.agree(a.publicKey).deriveKey(SHA256, bytes("salt"), bytes("info"), AES256GCM)
    assertEquals(kb.open(ka.seal(bytes("v"), aad), aad).map(same(_, bytes("v"))), Right(true))
  }
end ProtectSuite
