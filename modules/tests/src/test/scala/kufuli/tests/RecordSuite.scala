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

import boilerplate.Read
import boilerplate.Slice

import kufuli.*
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

class RecordSuite extends munit.FunSuite:

  private def gcmKey: SecretKey[AES256GCM] = got(SecretKey.of(AES256GCM)(hex(gcm256_key)))
  private val msg = hex(gcm256_msg)
  private val ad = hex(gcm256_aad)
  // Each record under its own nonce, as the record tier's caller owes.
  private def nonceOf(n: Int): Slice[Read] =
    val a = unhex(gcm256_iv)
    a(11) = (a(11) ^ n).toByte
    Slice.of(a)
  private def buffer(): Slice[boilerplate.Write] = Slice.of(new Array[Byte](msg.length + 16))

  test("the record cipher seals Wycheproof's GCM vector through one prepared engine and opens it back") {
    val cipher = gcmKey.cipher()
    val dst = new Array[Byte](msg.length + 16)
    assertEquals(cipher.encrypt(Slice.of(dst), msg, ad, hex(gcm256_iv)), Right(dst.length))
    assertEquals(hexOf(Slice.of(dst)), gcm256_sealed)
    val back = new Array[Byte](msg.length)
    assertEquals(cipher.decrypt(Slice.of(back), Slice.of(dst), ad, hex(gcm256_iv)), Right(msg.length))
    assert(same(Slice.of(back), msg))
    cipher.close()
  }

  test("the encryption budget refuses the record past its limit, and the byte budget a record that would pass it") {
    val byCount = gcmKey.cipher(AeadLimits.of(2, 1L << 20, 1))
    assert(byCount.encrypt(buffer(), msg, ad, nonceOf(0)).isRight)
    assert(byCount.encrypt(buffer(), msg, ad, nonceOf(1)).isRight)
    assertEquals(byCount.encrypt(buffer(), msg, ad, nonceOf(2)), Left(BudgetExhausted))
    assertEquals(byCount.budget, AeadBudget(0, (1L << 20) - 2L * msg.length, 1))
    val byBytes = gcmKey.cipher(AeadLimits.of(10, msg.length.toLong + 1, 1))
    assert(byBytes.encrypt(buffer(), msg, ad, nonceOf(0)).isRight)
    assertEquals(byBytes.encrypt(buffer(), msg, ad, nonceOf(1)), Left(BudgetExhausted))
    assertEquals(byBytes.budget, AeadBudget(9, 1, 1))
  }

  test("a record repeating the previous record's nonce raises on every platform, and a fresh nonce seals") {
    val cipher = gcmKey.cipher()
    assert(cipher.encrypt(buffer(), msg, ad, nonceOf(0)).isRight)
    assert(Try(cipher.encrypt(buffer(), msg, ad, nonceOf(0))).isFailure)
    assert(cipher.encrypt(buffer(), msg, ad, nonceOf(1)).isRight)
    cipher.close()
  }

  test("a forged record is AuthFailed and spends the forgery budget; with it spent, decryption is BudgetExhausted") {
    val cipher = gcmKey.cipher(AeadLimits.of(2, 1L << 20, 1))
    val forged = unhex(gcm256_sealed)
    forged(0) = (forged(0) ^ 1).toByte
    val back = Slice.of(new Array[Byte](msg.length))
    assertEquals(cipher.decrypt(back, Slice.of(forged), ad, hex(gcm256_iv)), Left(AuthFailed))
    assertEquals(cipher.decrypt(back, hex(gcm256_sealed), ad, hex(gcm256_iv)), Left(BudgetExhausted))
    assertEquals(cipher.budget.decryptFailures, 0L)
  }

  test("a prepared record cipher outlives its key's destroy, and a cipher and a protector used after close raise") {
    val key = gcmKey
    val cipher = key.cipher()
    key.destroy()
    val dst = new Array[Byte](msg.length + 16)
    assertEquals(cipher.encrypt(Slice.of(dst), msg, ad, hex(gcm256_iv)), Right(dst.length))
    assertEquals(hexOf(Slice.of(dst)), gcm256_sealed)
    cipher.close()
    assert(Try(cipher.decrypt(Slice.of(new Array[Byte](msg.length)), Slice.of(dst), ad, hex(gcm256_iv))).isFailure)
    val protector = got(SecretKey.of(AES128GCM)(hex(quic_aes_hp))).headerProtector()
    protector.close()
    assert(Try(protector.mask(hex(quic_aes_sample), Slice.of(new Array[Byte](5)))).isFailure)
  }

  test("header protection gives RFC 9001 A.2's AES mask and A.5's ChaCha20 mask, and one sample unprotected twice") {
    val aes = got(SecretKey.of(AES128GCM)(hex(quic_aes_hp))).headerProtector()
    val aesMask = new Array[Byte](5)
    aes.mask(hex(quic_aes_sample), Slice.of(aesMask))
    assertEquals(hexOf(Slice.of(aesMask)), quic_aes_mask)
    aes.close()
    val chacha = got(SecretKey.of(ChaCha20Poly1305)(hex(quic_cc_hp))).headerProtector()
    val first = new Array[Byte](5)
    val second = new Array[Byte](5)
    chacha.mask(hex(quic_cc_sample), Slice.of(first))
    chacha.mask(hex(quic_cc_sample), Slice.of(second))
    assertEquals(hexOf(Slice.of(first)), quic_cc_mask)
    assertEquals(hexOf(Slice.of(second)), quic_cc_mask)
    chacha.close()
  }

  test("RFC 9001 A.5 whole: keys from the traffic secret, sealed through the record tier and masked, is the RFC's packet") {
    val secret = got(PRK.of(SHA256)(hex(quic_cc_secret)))
    val none = Slice.of(Array.emptyByteArray)
    val packetKey = HKDF.expandLabel(SHA256, secret, "quic key", none, 32)
    val iv = HKDF.expandLabel(SHA256, secret, "quic iv", none, 12)
    val hpKey = HKDF.expandLabel(SHA256, secret, "quic hp", none, 32)
    assertEquals((hexOf(packetKey), hexOf(iv), hexOf(hpKey)), (quic_cc_key, quic_cc_iv, quic_cc_hp))
    val nonce = new Array[Byte](12)
    Nonce.xorInto(iv, quic_cc_pn.toLong, Slice.of(nonce))
    assertEquals(hexOf(Slice.of(nonce)), quic_cc_nonce)
    val packet = got(SecretKey.of(ChaCha20Poly1305)(packetKey)).cipher()
    val protector = got(SecretKey.of(ChaCha20Poly1305)(hpKey)).headerProtector()
    val header = unhex(quic_cc_header)
    val wire = header ++ new Array[Byte](17)
    assertEquals(packet.encrypt(Slice.of(wire).drop(header.length), hex(quic_cc_plaintext), Slice.of(header), Slice.of(nonce)), Right(17))
    // RFC 9001 5.4.2: the sample starts 4 bytes after the packet number's first byte, here byte 1; 5.4.1: a short
    // header's low 5 bits of byte 0 and the packet number's bytes are masked.
    val mask = new Array[Byte](5)
    protector.mask(Slice.of(wire).drop(1 + 4).take(16), Slice.of(mask))
    val pnLength = (wire(0) & 0x03) + 1
    wire(0) = (wire(0) ^ (mask(0) & 0x1f)).toByte
    (0 until pnLength).foreach(i => wire(1 + i) = (wire(1 + i) ^ mask(1 + i)).toByte)
    assertEquals(hexOf(Slice.of(wire)), quic_cc_packet)
    packet.close()
    protector.close()
  }

  test("usage limits that are not all positive are a programmer error") {
    assert(Try(AeadLimits.of(0, 1, 1)).isFailure)
    assert(Try(AeadLimits.of(1, 0, 1)).isFailure)
    assert(Try(AeadLimits.of(1, 1, 0)).isFailure)
    assertEquals(AeadLimits.of(1, 1, 1), AeadLimits.of(1, 1, 1))
  }

  test("a secret handed over as bytes is a PRK only at its hash's length") {
    assertEquals(PRK.of(SHA256)(Slice.of(new Array[Byte](31))).map(_ => ()), Left(InvalidKey.WrongLength(32, 31)))
    assert(PRK.of(SHA384)(Slice.of(new Array[Byte](48))).isRight)
  }
end RecordSuite
