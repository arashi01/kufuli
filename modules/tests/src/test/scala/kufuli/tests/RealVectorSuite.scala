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

class RealVectorSuite extends munit.FunSuite:

  private def hx(b: Array[Byte]): String = b.map(x => f"${x & 0xff}%02x").mkString
  private def hb(s: String): Array[Byte] = s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  test("SHA-512(\"abc\") == the FIPS 180-4 digest") {
    assertEquals(
      SHA512.digest(bytes("abc")).hex,
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    )
  }

  test("HKDF-SHA256 (RFC 5869 A.1): the PRK, which also anchors HMAC-SHA-256") {
    val prk = HKDF.extract(SHA256, Slice.of(hb("000102030405060708090a0b0c")), Slice.of(Array.fill(22)(0x0b.toByte)))
    assertEquals(prk.use(s => hx(s.toArray)), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
  }

  test("PBKDF2-HMAC-SHA256 and PBKDF2-HMAC-SHA1 derive Wycheproof's octets (pbkdf2_hmacsha256 tcId 52, pbkdf2_hmacsha1 tcId 56)") {
    import Vectors.*
    assertEquals(hexOf(PBKDF2.derive(SHA256, hex(pbkdf2sha256_password), hex(pbkdf2sha256_salt), pbkdf2sha256_iterations, 32)),
                 pbkdf2sha256_dk
    )
    assertEquals(hexOf(PBKDF2.derive(SHA1, hex(pbkdf2sha1_password), hex(pbkdf2sha1_salt), pbkdf2sha1_iterations, 32)), pbkdf2sha1_dk)
  }

  test("PBKDF2 to a key of an AEAD, an HMAC or a wrap spec is the key of the vector's octets") {
    import Vectors.*
    val aead = PBKDF2.derive(SHA256, hex(pbkdf2sha256_password), hex(pbkdf2sha256_salt), pbkdf2sha256_iterations, AES256GCM)
    val reference = got(SecretKey.of(AES256GCM)(hex(pbkdf2sha256_dk)))
    assertEquals(reference.open(aead.seal(bytes("m"), bytes("a")), bytes("a")).map(hexOf(_)), Right(hexOf(bytes("m"))))
    val mac = PBKDF2.derive(SHA256, hex(pbkdf2sha256_password), hex(pbkdf2sha256_salt), pbkdf2sha256_iterations, HMAC(SHA256))
    assertEquals(hexOf(mac.tag(bytes("m")).bytes.toSlice),
                 hexOf(got(SecretKey.of(HMAC(SHA256))(hex(pbkdf2sha256_dk))).tag(bytes("m")).bytes.toSlice)
    )
    val kek = PBKDF2.derive(SHA256, hex(pbkdf2sha256_password), hex(pbkdf2sha256_salt), pbkdf2sha256_iterations, AES256KW)
    val wrapped = got(kek.wrap(reference))
    assertEquals(hexOf(wrapped.toSlice), hexOf(got(got(SecretKey.of(AES256KW)(hex(pbkdf2sha256_dk))).wrap(reference)).toSlice))
  }

  test("PBKDF2-HMAC-SHA256 (RFC 7914 s11): password/salt/4096/32") {
    assertEquals(hx(PBKDF2.derive(SHA256, bytes("password"), bytes("salt"), 4096, 32).toArray),
                 "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    )
  }

  test("AES-KW (RFC 3394 s4.1): a 128-bit KEK wraps a 128-bit key to the published output") {
    val kek = got(SecretKey.of(AES128KW)(Slice.of(hb("000102030405060708090a0b0c0d0e0f"))))
    val target = got(SecretKey.of(AES128GCM)(Slice.of(hb("00112233445566778899aabbccddeeff"))))
    assertEquals(kek.wrap(target).map(w => hx(w.toSlice.toArray)), Right("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"))
  }

  test("Ed25519 (RFC 8032 s7.1 TEST 1): a published signature with one bit flipped is rejected") {
    val pub = got(PublicKey.parse(Ed25519)(Raw(Slice.of(hb("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")))))
    val sig =
      hb("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    val flipped = got(Signature.parse(Ed25519)(Slice.of(sig.updated(0, (sig(0) ^ 1).toByte))))
    assertEquals(pub.verify(Slice.of(Array.emptyByteArray), flipped), Left(SignatureRejected))
  }

  test("HMAC-SHA1 (RFC 2202 s3): the OATH interop vectors, a key under the hash length among them") {
    val cases = List(
      (Array.fill[Byte](20)(0x0b.toByte), "Hi There".getBytes("US-ASCII").nn, "b617318655057264e28bc0b6fb378c8ef146be00"),
      ("Jefe".getBytes("US-ASCII").nn, "what do ya want for nothing?".getBytes("US-ASCII").nn, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
      (Array.fill[Byte](20)(0xaa.toByte), Array.fill[Byte](50)(0xdd.toByte), "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
      (Array.tabulate[Byte](25)(i => (i + 1).toByte), Array.fill[Byte](50)(0xcd.toByte), "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
      (Array.fill[Byte](20)(0x0c.toByte), "Test With Truncation".getBytes("US-ASCII").nn, "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
      (Array.fill[Byte](80)(0xaa.toByte),
       "Test Using Larger Than Block-Size Key - Hash Key First".getBytes("US-ASCII").nn,
       "aa4ae5e15272d00e95705637ce8a3b55ed402112"
      ),
      (Array.fill[Byte](80)(0xaa.toByte),
       "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".getBytes("US-ASCII").nn,
       "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"
      )
    )
    for (k, data, want) <- cases do
      val key = got(SecretKey.of(HMAC(SHA1))(Slice.of(k)))
      val tag = key.tag(Slice.of(data))
      assertEquals(hx(tag.bytes.toSlice.toArray), want)
      assertEquals(key.verify(Slice.of(data), tag), Right(()))
  }
end RealVectorSuite
