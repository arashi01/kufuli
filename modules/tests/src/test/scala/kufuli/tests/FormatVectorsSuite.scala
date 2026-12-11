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
import kufuli.testkit.DRBG
import kufuli.tests.support.*

// Each of kufuli's formats has one vector made under the testkit's seeded source: every platform makes the same bytes
// and opens the pinned ones. The pins were computed apart from kufuli, by HMAC-DRBG and OpenSSL's primitives.
class FormatVectorsSuite extends munit.FunSuite:

  private val fixedKey = Array.tabulate[Byte](32)(i => (i + 1).toByte)
  private val label = bytes("kufuli escrow v1")

  test("a sealed box under the seeded source is the pinned box, and the pinned box opens") {
    val key = got(SecretKey.of(AES256GCM)(Slice.of(fixedKey)))
    val boxed = locally {
      given Random = DRBG(bytes("kufuli vector: sealed box"))
      key.seal(bytes("kufuli sealed box v1"), bytes("record-42"))
    }
    assertEquals(hexOf(boxed.toSlice), FormatVectorsSuite.sealedBox)
    val opened = SealedBox.parse(AES256GCM)(hex(FormatVectorsSuite.sealedBox)).flatMap(key.open(_, bytes("record-42")))
    assertEquals(opened.map(same(_, bytes("kufuli sealed box v1"))), Right(true))
  }

  test("a segment stream under the seeded source is the pinned stream, and the pinned stream opens") {
    val key = got(SecretKey.of(ChaCha20Poly1305)(Slice.of(fixedKey)))
    val stream = locally {
      given Random = DRBG(bytes("kufuli vector: segments"))
      val w = Segments.sealer(key, bytes("stream-7"))
      List(w.header, w.seal(bytes("segment one"), last = false), w.seal(bytes("segment two"), last = true))
    }
    assertEquals(stream.map(b => hexOf(b.toSlice)).mkString("."), FormatVectorsSuite.segments)
    val pinned = FormatVectorsSuite.segments.split('.').toList
    val opener = Segments.opener(key, hex(pinned(0)), bytes("stream-7"))
    assertEquals(opener.open(hex(pinned(1)), last = false).map(same(_, bytes("segment one"))), Right(true))
    assertEquals(opener.open(hex(pinned(2)), last = true).map(same(_, bytes("segment two"))), Right(true))
    assertEquals(opener.finish(), Right(()))
  }

  test("an escrow record under the seeded source is the pinned record, and the pinned record recovers the root") {
    val root = got(SecretKey.of(AES256GCM)(Slice.of(fixedKey)))
    val keeper = got(SecretKey.of(HMAC(SHA256))(Slice.of(fixedKey.reverse)))
    val organisation = KeyPair(
      got(PublicKey.parse(X25519)(Raw(hex(Vectors.x25519_bobPublic)))),
      got(PrivateKey.of(X25519)(hex(Vectors.x25519_bobPrivate)))
    )
    val record = locally {
      given Random = DRBG(bytes("kufuli vector: escrow"))
      Escrow.split(root, keeper, organisation.publicKey)
    }
    val parts = List(record.salt, record.wrappedRoot, record.organisationShare.enc, record.organisationShare.ciphertext)
    assertEquals(parts.map(b => hexOf(b.toSlice)).mkString("."), FormatVectorsSuite.escrow)

    val pinned = FormatVectorsSuite.escrow.split('.').toList.map(p => Bytes(unhex(p)))
    val stored = Escrow.Record(pinned(0), pinned(1), HPKE.Sealed(pinned(2), pinned(3)))
    val recovered = HPKE
      .open(HPKE.Suite.X25519ChaCha20Poly1305, organisation, stored.organisationShare, label, label)
      .flatMap(share => Escrow.recover(stored, keeper, share, AES256GCM))
    val box = got(SealedBox.parse(AES256GCM)(hex(FormatVectorsSuite.sealedBox)))
    assertEquals(recovered.flatMap(_.open(box, bytes("record-42"))).map(same(_, bytes("kufuli sealed box v1"))), Right(true))
  }
end FormatVectorsSuite

object FormatVectorsSuite:
  val sealedBox: String = "0179d1ad8a16e9accfaf4eb41fd4af8d62219a78d5622032ace38f4fb72c9a84d1002f6e71d2c513e2b4e665f1f5aaf43a"
  val segments: String = List(
    "10af0f6719ba85d10a624679976ca2a4ffd675115afcf20fd08ec036b7cd5c22",
    "86f6df8ac423566c89dbdbfad530ea00f3e20c44e3afbe00c22882",
    "3ce1890ea447c7f11afafedd8fefadd868ce373e2d916640de2d56"
  ).mkString(".")
  val escrow: String = List(
    "18db1b3cf8f61a1e8680c4c4dd0808a3756e9d81ef98b3617819ff9a117bb4db",
    "8ba64b964f9a89f53f77e07f882b9416df1cc799c4388d07bd7bc332e542052d1cf3b580496147ce",
    "aee41f0da975d4814411837d707da9e8fa5003d20f50f37a9238c3f76796295c",
    "611bcd2b831bf524c32e7623d9d9c904bdeb471cacb83a51a99032b609c48f2c4d03a3d374705deeabd428ff6e9a1a6f"
  ).mkString(".")
end FormatVectorsSuite
