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

import boilerplate.Slice

import kufuli.*
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

/** Each primitive against a vector from a primary source, through the doors a consumer uses. */
class KnownAnswersSuite extends munit.FunSuite:

  private def aeadKat[A <: AeadAlgorithm](spec: AeadSpec[A], key: String, iv: String, aad: String, msg: String, ciphertext: String)(using
    AEAD[A]): Unit =
    val k = got(SecretKey.of(spec)(hex(key)))
    val n = got(Nonce.parse(spec)(hex(iv)))
    assertEquals(hexOf(k.encrypt(n, hex(aad), hex(msg)).toSlice), ciphertext)
    assertEquals(k.decrypt(n, hex(aad), hex(ciphertext)).map(hexOf(_)), Right(msg))

  test("SHA-256 of 'abc' is FIPS 180-2's digest") {
    assertEquals(SHA256.digest(bytes("abc")).hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  }

  test("interop.MD5 of 'abc' is RFC 1321 A.5's digest, one-shot and fed in parts") {
    assertEquals(interop.MD5.digest(bytes("abc")).hex, "900150983cd24fb0d6963f7d28e17f72")
    val h = interop.MD5.hasher()
    h.update(bytes("a"))
    h.update(bytes("bc"))
    assertEquals(h.digest.hex, "900150983cd24fb0d6963f7d28e17f72")
    h.close()
  }

  test("HMAC-SHA-256 admits RFC 4231 case 2's 4-byte key and gives its tag") {
    val tag = SecretKey.of(HMAC(SHA256))(bytes("Jefe")).map(_.tag(bytes("what do ya want for nothing?")))
    assertEquals(tag.map(t => hexOf(t.bytes.toSlice)), Right("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))
  }

  test("HKDF-SHA-256 extract then expand gives RFC 5869 A.1's OKM") {
    val prk = HKDF.extract(SHA256, hex("000102030405060708090a0b0c"), Slice.of(Array.fill[Byte](22)(0x0b)))
    assertEquals(
      hexOf(HKDF.expand(SHA256, prk, hex("f0f1f2f3f4f5f6f7f8f9"), 42)),
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
  }

  test("HKDF-Expand-Label lays out RFC 9846 7.1's HkdfLabel") {
    assertEquals(hexOf(Probe.label("key", 16)), "001009746c733133206b657900")
  }

  test("an HKDF label with a character outside ASCII is refused, so two labels never derive one key") {
    assert(Try(Probe.label("kéy", 16)).isFailure && Try(Probe.label("küy", 16)).isFailure)
    assert(Try(Probe.label("key", 16)).isSuccess)
  }

  test("AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305 encrypt to their vectors and decrypt under the received nonce") {
    aeadKat(AES256GCM, gcm256_key, gcm256_iv, gcm256_aad, gcm256_msg, gcm256_sealed)
    aeadKat(AES128GCM, gcm128_key, gcm128_iv, gcm128_aad, gcm128_msg, gcm128_sealed)
    aeadKat(ChaCha20Poly1305, chacha_key, chacha_iv, chacha_aad, chacha_msg, chacha_sealed)
  }

  test("ECDSA P-256, P-384 and P-521 verify Wycheproof's P1363 signatures from their SPKI") {
    def kat[C <: Curve](spec: CurveSpec[C], spki: String, msg: String, sig: String)(using Keys[C], Signing[C], Scheme.Default[C]): Unit =
      val key = got(PublicKey.parse(spec)(SPKI(hex(spki))))
      assertEquals(key.verify(hex(msg), got(Signature.parse(spec)(hex(sig)))), Right(()))
    kat(P256, p256_spki, p256_msg, p256_sig)
    kat(P384, p384_spki, p384_msg, p384_sig)
    kat(P521, p521_spki, p521_msg, p521_sig)
  }

  test("ECDSA on P-256, P-384 and P-521 signs to twice the curve's field length, and the signature verifies") {
    def signs[C <: Curve](spec: CurveSpec[C], width: Int)(using Keys[C], Signing[C], Scheme.Default[C], KeyType.Unparameterised[C]): Unit =
      val pair = spec.generate()
      // A P-521 coordinate takes 66 octets at about half of its values, so eight signatures reach that length.
      List.fill(8)(pair.privateKey.sign(bytes("m"))).foreach { sig =>
        assertEquals(sig.bytes.toSlice.length, 2 * width)
        assertEquals(pair.publicKey.verify(bytes("m"), sig), Right(()))
      }
    signs(P256, 32)
    signs(P384, 48)
    signs(P521, 66)
  }

  test("AES-KWP and AES-KW wrap Wycheproof's keys to their vectors, and an unwrapped key wraps again to the same") {
    val kwp = got(SecretKey.of(AES256KWP)(hex(kwp_key)))
    assertEquals(kwp.wrap(got(SecretKey.of(AES256GCM)(hex(kwp_msg)))).map(w => hexOf(w.toSlice)), Right(kwp_wrapped))
    assertEquals(kwp.unwrap(hex(kwp_wrapped), AES256GCM).map(k => hexOf(got(kwp.wrap(k)).toSlice)), Right(kwp_wrapped))
    val kw = got(SecretKey.of(AES256KW)(hex(kw_key)))
    assertEquals(kw.wrap(got(SecretKey.of(AES256GCM)(hex(kw_msg)))).map(w => hexOf(w.toSlice)), Right(kw_wrapped))
  }

  test("ML-KEM-768 decapsulates Wycheproof's ciphertext under its seed's key, and an encapsulation to its ek opens there") {
    val kem = got(PrivateKey.of(MLKEM768)(hex(mlkem768_seed)))
    assertEquals(kem.decapsulate(got(KemCiphertext.parse(MLKEM768)(hex(mlkem768_c)))).use(hexOf), mlkem768_K)
    val toEk = got(PublicKey.parse(MLKEM768)(Raw(hex(mlkem768_ek)))).encapsulate()
    assertEquals(kem.decapsulate(toEk.ciphertext).use(hexOf), toEk.secret.use(hexOf))
  }

  test("ML-DSA-65 verifies Wycheproof's signature under its raw public key") {
    val key = got(PublicKey.parse(MLDSA65)(Raw(hex(mldsa65_public))))
    assertEquals(key.verify(hex(mldsa65_msg), got(Signature.parse(MLDSA65)(hex(mldsa65_sig)))), Right(()))
  }

  test("a Digest equals another of the same content, hashes alike, and differs from one a byte apart") {
    val d = SHA256.digest(bytes("a bearer token"))
    val again = got(Digest.parse(SHA256)(Slice.of(d.toSlice.toArray)))
    val flipped = d.toSlice.toArray
    flipped(31) = (flipped(31) ^ 1).toByte
    assert(d == again && d.hashCode == again.hashCode)
    assert(d != got(Digest.parse(SHA256)(Slice.of(flipped))))
  }

  test("a digest received from elsewhere is refused at another length") {
    assert(Digest.parse(SHA256)(Slice.of(new Array[Byte](31))).isLeft)
  }
end KnownAnswersSuite
