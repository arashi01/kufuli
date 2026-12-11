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
import kufuli.tests.support.*

/** Each value's door checks its length or encoding, and DER has one spelling per value. */
class FormatsSuite extends munit.FunSuite:

  test("each value's door names the length or form it refuses") {
    assertEquals(SecretKey.of(AES256GCM)(Slice.of(new Array[Byte](31))).map(_ => ()), Left(InvalidKey.WrongLength(32, 31)))
    assert(SecretKey.of(HMAC(SHA256))(Slice.of(new Array[Byte](48))).isRight)
    assert(SealedBox.parse(AES256GCM)(Slice.of(new Array[Byte](5))).isLeft)
    assert(SealedBox.parse(AES256GCM)(Slice.of(Array.fill[Byte](64)(9))).isLeft)
    assert(Signature.parse(Ed25519)(Slice.of(new Array[Byte](63))).isLeft)
    assert(Signature.parse(P256)(Slice.of(new Array[Byte](64))).isRight)
    assert(Tag.parse(HMAC(SHA256))(Slice.of(new Array[Byte](31))).isLeft)
    assert(Signature.parse(RSA)(Slice.of(Array.emptyByteArray)).isLeft)
    assert(Signature.parse(RSA)(Slice.of(new Array[Byte](1))).isRight)
    assert(KemCiphertext.parse(MLKEM768)(Slice.of(new Array[Byte](10))).isLeft)
    assert(Nonce.parse(AES256GCM)(Slice.of(new Array[Byte](11))).isLeft)
  }

  test("an ECDSA signature round-trips through DER, its integers minimal, and empty DER is refused") {
    // r || s with both halves' high bit set, which DER carries behind a zero octet.
    val raw = Array.tabulate[Byte](64)(i => if i == 0 || i == 32 then 0x80.toByte else (i + 1).toByte)
    val sig = got(Signature.parse(P256)(Slice.of(raw)))
    val der = sig.der.toSlice.toArray
    assertEquals(der(0), 0x30.toByte)
    assertEquals(Signature.parse(P256)(Signature.DER(Slice.of(der))).map(_.toSlice.toArray.toList), Right(raw.toList))
    assert(Signature.parse(P256)(Signature.DER(Slice.of(Array[Byte](0x30, 0x00)))).isLeft)
    assert(Signature.parse(P256)(Signature.DER(Slice.of(Array.emptyByteArray))).isLeft)
  }

  test("one ECDSA signature has one DER spelling: trailing bytes, a long-form length and a padded or negative INTEGER are refused") {
    val der = got(Signature.parse(P256)(Slice.of(Array.tabulate[Byte](64)(i => (i + 1).toByte)))).der.toSlice.toArray
    assert(Signature.parse(P256)(Signature.DER(Slice.of(der))).isRight)
    assert(Signature.parse(P256)(Signature.DER(Slice.of(der :+ 0.toByte))).isLeft)
    assert(Signature.parse(P256)(Signature.DER(Slice.of(Array[Byte](0x30, 0x81.toByte, der(1)) ++ der.drop(2)))).isLeft)
    assert(Signature.parse(P256)(Signature.DER(Slice.of(Array[Byte](0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x01, 0x02, 0x01, 0x01)))).isLeft)
    assert(Signature.parse(P256)(Signature.DER(Slice.of(Array[Byte](0x30, 0x06, 0x02, 0x01, 0x80.toByte, 0x02, 0x01, 0x01)))).isLeft)
  }

  test("an SPKI with bytes past its SEQUENCE, or a long-form length short form holds, is Malformed at the door") {
    val spki = X25519.generate().publicKey.spki.toSlice.toArray
    assert(PublicKey.parse(X25519)(SPKI(Slice.of(spki))).isRight)
    assertEquals(PublicKey.parse(X25519)(SPKI(Slice.of(spki ++ Array.fill[Byte](32)(0x11)))).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(X25519)(SPKI(Slice.of(Array[Byte](0x30, 0x81.toByte, spki(1)) ++ spki.drop(2)))).map(_ => ()),
                 Left(InvalidKey.Malformed)
    )
  }
end FormatsSuite
