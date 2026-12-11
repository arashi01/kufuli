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
import boilerplate.codec

import kufuli.*
import kufuli.jose.*
import kufuli.tests.support.*

class RecipeSuite extends munit.FunSuite:

  private val prepared = bytes("prepared")

  test("a keyring routes a v2 box by its id, and one that holds no such id reports a forgery") {
    val ring = got(got(Keyring.of(KeyId(1) -> AES256GCM.generate())).rotated(KeyId(2) -> AES256GCM.generate()))
    val box = ring.seal(bytes("payload"), bytes(""))
    assertEquals(ring.open(box, bytes("")).map(same(_, bytes("payload"))), Right(true))
    val other = got(Keyring.of(KeyId(9) -> AES256GCM.generate()))
    assertEquals(other.open(box, bytes("")), Left(AuthFailed))
  }

  test("a MAC keyring refuses a retired key's tag over other data") {
    val k1 = HMAC(SHA256).generate()
    val ring = got(got(Keyring.of(KeyId(1) -> k1)).rotated(KeyId(2) -> HMAC(SHA256).generate()))
    assertEquals(ring.verify(bytes("forged"), k1.tag(bytes("cookie"))), Left(SignatureRejected))
  }

  test("an unwrap to a named algorithm checks the recovered length, and a corrupted wrapping is AuthFailed") {
    val kek = AES256KW.generate()
    val wrapped = got(kek.wrap(AES256GCM.generate())).toSlice.toArray
    assert(kek.unwrap(Slice.of(wrapped), AES256GCM).isRight)
    assertEquals(kek.unwrap(Slice.of(wrapped), AES128GCM).map(_ => ()), Left(InvalidKey.WrongLength(16, 32)))
    wrapped(0) = (wrapped(0) ^ 0xff).toByte
    assertEquals(kek.unwrap(Slice.of(wrapped), AES256GCM).map(_ => ()), Left(AuthFailed))
  }

  test("a shared secret borrows its bytes, refuses a borrow after destruction, and destroys idempotently") {
    val secret = X25519.generate().privateKey.agree(X25519.generate().publicKey)
    assertEquals(secret.use(_.length), 32)
    secret.destroy()
    assert(Try(secret.use(_.length)).failed.toOption.exists { case _: IllegalStateException => true; case _ => false })
    assert(Try(secret.destroy()).isSuccess)
  }

  test("prepared MAC, Ed25519 and P-256 handles sign and verify what the one-shot operations do") {
    val mk = HMAC(SHA256).generate()
    val tag = mk.authenticator().tag(prepared)
    assertEquals(mk.authenticator().verify(prepared, tag), Right(()))
    assertEquals(mk.verify(prepared, tag), Right(()))
    assertEquals(mk.authenticator().verify(bytes("other"), tag), Left(SignatureRejected))
    val ed = Ed25519.generate()
    val edSig = ed.privateKey.signer().sign(prepared)
    assertEquals(ed.publicKey.verifier().verify(prepared, edSig), Right(()))
    assertEquals(ed.publicKey.verify(prepared, edSig), Right(()))
    val ec = P256.generate()
    val ecSig = ec.privateKey.signer().sign(prepared)
    assertEquals(ec.publicKey.verifier().verify(prepared, ecSig), Right(()))
    assertEquals(ec.publicKey.verifier().verify(bytes("other"), ecSig), Left(SignatureRejected))
  }

  test("a generated key exports its PKCS#8, raw and SPKI forms") {
    val ed = Ed25519.generate()
    assert(ed.privateKey.pkcs8.isRight)
    assertEquals(ed.publicKey.raw.toSlice.length, 32)
    assertEquals(PublicKey.parse(Ed25519)(ed.publicKey.spki).map(_ => ()), Right(()))
  }

  private def member(json: String, name: String): Array[Byte] =
    got(codec.Base64Url.decode(s""""$name":"([^"]+)"""".r.findFirstMatchIn(json).flatMap(m => Option(m.group(1))).getOrElse("")))

  test("an RSA SPKI whose exponent DER carries without a leading zero keeps that exponent") {
    // 65537 is 02 03 01 00 01: its top bit is clear, so DER adds no leading zero, and a reader that
    // skips the first content octet unconditionally reads the exponent as 1.
    def tlv(tag: Int, c: Array[Byte]): Array[Byte] =
      val h =
        if c.length < 0x80 then Array[Byte](tag.toByte, c.length.toByte)
        else if c.length < 0x100 then Array[Byte](tag.toByte, 0x81.toByte, c.length.toByte)
        else Array[Byte](tag.toByte, 0x82.toByte, (c.length >> 8).toByte, c.length.toByte)
      h ++ c
    def seq(parts: Array[Byte]*): Array[Byte] = tlv(0x30, parts.foldLeft(Array.emptyByteArray)(_ ++ _))
    val modulus = RSA.generate(RSA.bits(2048)).publicKey
    val n = member(JWK.of("n", modulus).json, "n")
    val rsaOid = Array[Byte](0x2a, 0x86.toByte, 0x48, 0x86.toByte, 0xf7.toByte, 0x0d, 0x01, 0x01, 0x01)
    val spki = seq(seq(tlv(0x06, rsaOid), tlv(0x05, Array.emptyByteArray)),
                   tlv(0x03, Array[Byte](0) ++ seq(tlv(0x02, Array[Byte](0) ++ n), tlv(0x02, Array[Byte](1, 0, 1))))
    )
    val json = JWK.of("r", got(PublicKey.parse(RSA)(SPKI(Slice.of(spki))))).json
    assertEquals(member(json, "e").toList, List[Byte](1, 0, 1))
    assertEquals(member(json, "n").toList, n.toList)
  }

  test("an RSA key from components keeps its modulus whatever width its exponent was given in") {
    val n = member(JWK.of("n", RSA.generate(RSA.bits(2048)).publicKey).json, "n")
    val key = got(PublicKey.of(RSA)(RSA.Components(Slice.of(n), Slice.of(Array[Byte](0, 1, 0, 1)))))
    val again = got(PublicKey.parse(RSA)(key.spki))
    assertEquals(member(JWK.of("r", again).json, "n").toList, n.toList)
    assertEquals(member(JWK.of("r", again).json, "e").toList, List[Byte](1, 0, 1))
  }
end RecipeSuite
