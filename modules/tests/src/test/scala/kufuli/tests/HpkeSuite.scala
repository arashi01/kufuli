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

import boilerplate.Bytes
import boilerplate.Slice

import kufuli.*
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

class HpkeSuite extends munit.FunSuite:

  private def recipient: KeyPair[X25519] =
    KeyPair(got(PublicKey.parse(X25519)(Raw(hex(hpke_pkRm)))), got(PrivateKey.of(X25519)(hex(hpke_skRm))))
  // The vector's ephemeral key, drawn as a seal draws it, so the seal reproduces RFC 9180 A.1.1.
  private def vectorSource: Random = Random.of { dst =>
    val _ = hex(hpke_skEm).copyInto(dst)
  }

  test("a seal under RFC 9180 A.1.1's ephemeral key gives its enc and ciphertext, and the recipient opens it") {
    val box =
      given Random = vectorSource
      HPKE.seal(HPKE.Suite.X25519AES128GCM, recipient.publicKey, hex(hpke_info), hex(hpke_aad), hex(hpke_pt))
    assertEquals((hexOf(box.enc.toSlice), hexOf(box.ciphertext.toSlice)), (hpke_pkEm, hpke_ct))
    assertEquals(HPKE.open(HPKE.Suite.X25519AES128GCM, recipient, box, hex(hpke_info), hex(hpke_aad)).map(hexOf(_)), Right(hpke_pt))
  }

  test("a box opens only under its info and aad, and to its recipient") {
    val box = HPKE.seal(HPKE.Suite.X25519ChaCha20Poly1305, recipient.publicKey, bytes("info"), bytes("aad"), bytes("for one reader"))
    assertEquals(HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, recipient, box, bytes("info"), bytes("aad")).map(hexOf(_)),
                 Right(hexOf(bytes("for one reader")))
    )
    assertEquals(HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, recipient, box, bytes("other"), bytes("aad")).map(_ => ()), Left(AuthFailed))
    assertEquals(HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, recipient, box, bytes("info"), bytes("other")).map(_ => ()), Left(AuthFailed))
    val stranger = X25519.generate()
    assertEquals(HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, stranger, box, bytes("info"), bytes("aad")).map(_ => ()), Left(AuthFailed))
  }

  test("an encapsulated key that is no X25519 point, or a small-order one, is refused before any agreement") {
    val box = HPKE.seal(HPKE.Suite.X25519AES256GCM, recipient.publicKey, bytes(""), bytes(""), bytes("m"))
    val short = HPKE.Sealed(Bytes(Slice.of(new Array[Byte](31))), box.ciphertext)
    assertEquals(HPKE.open(HPKE.Suite.X25519AES256GCM, recipient, short, bytes(""), bytes("")).map(_ => ()),
                 Left(InvalidKey.WrongLength(32, 31))
    )
    val zero = HPKE.Sealed(Bytes(Slice.of(new Array[Byte](32))), box.ciphertext)
    assertEquals(HPKE.open(HPKE.Suite.X25519AES256GCM, recipient, zero, bytes(""), bytes("")).map(_ => ()), Left(InvalidKey.WeakPoint))
  }
end HpkeSuite
