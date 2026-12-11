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
import kufuli.tests.wycheproof.*

/** What Node and aws-lc both serve and the JDK does not, against Wycheproof. */
class NodeNativeVectorSuite extends munit.FunSuite:
  import WycheproofRuns.*

  test("AES-256-GCM-SIV seals to and opens Wycheproof's vectors") {
    sealsAndOpens(AesGcmSivTestJson.json, AES256GCMSIV)
  }

  test("Wycheproof ECDSA secp256k1 in P1363 form (raw r||s): verify corpus") {
    val run = runVerify(
      EcdsaSecp256k1Sha256P1363TestJson.json,
      g => g.field("publicKeyDer").str,
      (spki, msg, sig) =>
        (for
          k <- PublicKey.parse(Secp256k1)(SPKI(Slice.of(hb(spki)))).toOption
          s <- Signature.parse(Secp256k1)(Slice.of(hb(sig))).toOption
        yield k.verify(Slice.of(hb(msg)), s).isRight).getOrElse(false)
    )
    assert(run > 100)
  }

  test("ECDSA on secp256k1 signs to 64 octets, twice its field length, and the signature verifies") {
    val pair = Secp256k1.generate()
    List.fill(8)(pair.privateKey.sign(bytes("m"))).foreach { sig =>
      assertEquals(sig.bytes.toSlice.length, 64)
      assertEquals(pair.publicKey.verify(bytes("m"), sig), Right(()))
    }
  }

  // aws-lc crypto/digest_extra/digest_test.cc's Ethereum Keccak-256 of "abc".
  test("Keccak-256 of 'abc' is aws-lc's vector, one-shot and fed in parts") {
    val expected = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assertEquals(Keccak256.digest(bytes("abc")).hex, expected)
    val h = Keccak256.hasher()
    h.update(bytes("a"))
    h.update(bytes("bc"))
    assertEquals(h.digest.hex, expected)
    h.close()
  }
  test("RFC 7468 Figure 12's secp256k1 key: its point, uncompressed and compressed, reads back to the same key") {
    val key = got(PrivateKey.parse(Secp256k1)(PKCS8(hex(Vectors.rfc7468_secp256k1_pkcs8)))).publicKey()
    val uncompressed = key.raw
    val compressed = key.point(PointForm.Compressed)
    assertEquals((uncompressed.toSlice.length, compressed.toSlice.length), (65, 33))
    assertEquals(PublicKey.parse(Secp256k1)(uncompressed).map(_.spki), Right(key.spki))
    assertEquals(PublicKey.parse(Secp256k1)(compressed).map(_.spki), Right(key.spki))
  }
end NodeNativeVectorSuite
