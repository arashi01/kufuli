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
import kufuli.tests.support.*

/** Keys enter through typed doors and leave through their encodings, one refusal rule at every
  * door.
  */
class KeyDoorsSuite extends munit.FunSuite:

  private def curve[C <: Curve](spec: CurveSpec[C], width: Int)(using
    Keys[C],
    Signing[C],
    Scheme.Default[C],
    KeyType.Unparameterised[C]): Unit =
    val pair = spec.generate()
    val s = pair.privateKey.sign(bytes("token"))
    assertEquals(s.toSlice.length, width)
    assertEquals(pair.publicKey.verify(bytes("token"), s), Right(()))
    assertEquals(PublicKey.parse(spec)(pair.publicKey.spki).map(_.spki), Right(pair.publicKey.spki))
    assertEquals(Signature.parse(spec)(s.der), Right(s))
    assertEquals(pair.publicKey.verify(bytes("token"), got(Signature.parse(spec)(s.der))), Right(()))
  end curve

  private def mldsa[M <: SignatureAlgorithm](
    spec: MLDSASpec[M])(using Keys[M], RawKeys[M], Signing[M], Scheme.Default[M], KeyType.Unparameterised[M]): Unit =
    val pair = spec.generate()
    val message = bytes("release key, 2030 and after")
    val s = pair.privateKey.sign(message)
    assertEquals(s.toSlice.length, spec.signatureLength)
    assertEquals(pair.publicKey.raw.toSlice.length, spec.publicKeyLength)
    assertEquals(PublicKey.parse(spec)(pair.publicKey.raw).flatMap(_.verify(message, s)), Right(()))

  private def ecdh[C <: Curve](spec: CurveSpec[C])(using Keys[C], Agreement[C], KeyType.Unparameterised[C]): Unit =
    val x = spec.generate()
    val y = spec.generate()
    assertEquals(x.privateKey.agree(y.publicKey).use(hexOf), y.privateKey.agree(x.publicKey).use(hexOf))

  private def kem[K <: KemAlgorithm](spec: KemSpec[K])(using Keys[K], RawKeys[K], KEM[K], KeyType.Unparameterised[K]): Unit =
    val pair = spec.generate()
    val e = got(PublicKey.parse(spec)(pair.publicKey.raw)).encapsulate()
    assertEquals(pair.privateKey.decapsulate(e.ciphertext).use(hexOf), e.secret.use(hexOf))
    assertEquals(e.ciphertext.bytes.toSlice.length, spec.ciphertextLength)

  test("Ed25519 signs and verifies, and a changed message is rejected") {
    val ed = Ed25519.generate()
    val sig = ed.privateKey.sign(bytes("manifest"))
    assertEquals(ed.publicKey.verify(bytes("manifest"), sig), Right(()))
    assertEquals(ed.publicKey.verify(bytes("manifesT"), sig), Left(SignatureRejected))
  }

  test("an Ed25519 key's raw, SPKI and PKCS#8 forms each read back to a key that works") {
    val ed = Ed25519.generate()
    val sig = ed.privateKey.sign(bytes("manifest"))
    assertEquals(PublicKey.parse(Ed25519)(ed.publicKey.raw).flatMap(_.verify(bytes("manifest"), sig)), Right(()))
    assertEquals(PublicKey.parse(Ed25519)(ed.publicKey.spki).map(_.spki), Right(ed.publicKey.spki))
    val again = got(PrivateKey.parse(Ed25519)(got(ed.privateKey.pkcs8)))
    assertEquals(ed.publicKey.verify(bytes("m"), again.sign(bytes("m"))), Right(()))
  }

  test("a door refuses another family's SPKI as Malformed and a short raw key as WrongLength") {
    val ed = Ed25519.generate()
    assertEquals(PublicKey.parse(P256)(ed.publicKey.spki), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(Ed25519)(Raw(bytes("short"))), Left(InvalidKey.WrongLength(32, 5)))
  }

  test("a prepared signer and verifier agree with the key's own operations") {
    val ed = Ed25519.generate()
    val signer = ed.privateKey.signer()
    val verifier = ed.publicKey.verifier()
    assertEquals(verifier.verify(bytes("p"), signer.sign(bytes("p"))), Right(()))
    assertEquals(verifier.verify(bytes("q"), ed.privateKey.sign(bytes("p"))), Left(SignatureRejected))
  }

  test("ECDSA on P-256, P-384 and P-521 signs fixed-width r || s, round-trips its SPKI and its DER signature") {
    curve(P256, 64)
    curve(P384, 96)
    curve(P521, 132)
  }

  test("ML-DSA-65 signs and verifies through its raw public key") {
    mldsa(MLDSA65)
  }

  test("RSA-3072 signs and verifies under PSS-SHA-256, PSS-SHA-384 and PKCS#1-SHA-256, and round-trips its SPKI") {
    val rsa = RSA.generate(RSA.bits(3072))
    for scheme <- List(Scheme.RSAPSS(SHA256), Scheme.RSAPSS(SHA384), Scheme.RSAPKCS1(SHA256)) do
      assertEquals(rsa.publicKey.verify(bytes("doc"), rsa.privateKey.sign(bytes("doc"), scheme), scheme), Right(()))
    assertEquals(PublicKey.parse(RSA)(rsa.publicKey.spki).map(_.spki), Right(rsa.publicKey.spki))
    val oaep = rsa.publicKey.encrypt(bytes("k"), OAEP(SHA256))
    assertEquals(rsa.privateKey.decrypt(oaep.toSlice, OAEP(SHA256)).map(same(_, bytes("k"))), Right(true))
  }

  test("an RSA size outside 2048 to 16384 bits is a programmer error") {
    assert(Try(RSA.bits(1024)).isFailure)
    assert(Try(RSA.bits(2048)).isSuccess)
  }

  test("an RSA key from components below 2048 bits is refused at both component doors, and 2048 bits is admitted") {
    val e = hex("010001")
    val under = RSA.Components(Slice.of(Array(0x7f.toByte) ++ Array.fill[Byte](255)(0xff.toByte)), e)
    val floor = RSA.Components(Slice.of(Array(0x80.toByte) ++ Array.fill[Byte](255)(0xff.toByte)), e)
    assertEquals(PublicKey.of(RSA)(under), Left(InvalidKey.Unsupported))
    assertEquals(ImportedPublicKey.of(ImportedPublicKey)(under), Left(InvalidKey.Unsupported))
    assert(PublicKey.of(RSA)(floor).isRight)
    assert(ImportedPublicKey.of(ImportedPublicKey)(floor).isRight)
  }

  test("X25519 and ECDH on P-256, P-384 and P-521 agree both ways") {
    val a = X25519.generate()
    val b = X25519.generate()
    assertEquals(a.privateKey.agree(b.publicKey).use(hexOf), b.privateKey.agree(a.publicKey).use(hexOf))
    ecdh(P256)
    ecdh(P384)
    ecdh(P521)
  }

  test("an X25519 small-order point is WeakPoint at the raw, the SPKI and the imported-key door") {
    assertEquals(PublicKey.parse(X25519)(Raw(Slice.of(new Array[Byte](32)))), Left(InvalidKey.WeakPoint))
    assertEquals(PublicKey.parse(X25519)(Probe.zeroX25519Spki), Left(InvalidKey.WeakPoint))
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(Probe.zeroX25519Spki), Left(InvalidKey.WeakPoint))
  }

  test("ML-KEM-768 and ML-KEM-1024 keys read raw, encapsulate and decapsulate to one secret at their ciphertext length") {
    kem(MLKEM768)
    kem(MLKEM1024)
  }

  test("an ML-KEM-768 key failing FIPS 203's modulus check is Malformed at the raw and the SPKI door, and its well-formed twin reads") {
    val badEk = Array.fill[Byte](1184)(0xff.toByte)
    val goodSpki = MLKEM768.generate().publicKey.spki.toSlice.toArray
    val badSpki = goodSpki.take(goodSpki.length - 1184) ++ badEk
    assertEquals(PublicKey.parse(MLKEM768)(Raw(Slice.of(badEk))).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(MLKEM768)(SPKI(Slice.of(badSpki))).map(_ => ()), Left(InvalidKey.Malformed))
    assert(PublicKey.parse(MLKEM768)(SPKI(Slice.of(goodSpki))).isRight)
  }

  test("an ML-KEM SPKI has no imported-key arm") {
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(MLKEM768.generate().publicKey.spki).map(_ => ()), Left(InvalidKey.Unsupported))
  }

  test("an SPKI's length in long form where short form holds, with a leading zero octet, indefinite, or five octets wide is Malformed") {
    val spki = Ed25519.generate().publicKey.spki.toSlice.toArray
    val body = spki.drop(2)
    def door(der: Array[Byte]) = ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(der)))
    assertEquals(spki(1), body.length.toByte)
    assert(door(spki).isRight)
    for head <- List(List(0x30, 0x81, body.length), List(0x30, 0x82, 0, body.length), List(0x30, 0x85, 0, 0, 0, 0, body.length)) do
      assertEquals(door(head.map(_.toByte).toArray ++ body).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(door(Array[Byte](0x30, 0x80.toByte) ++ body ++ Array[Byte](0, 0)).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a compressed P-256 point reads at the SPKI and the imported-key door, verifies its key's signature, and exports uncompressed") {
    val pair = P256.generate()
    val full = pair.publicKey.spki.toSlice.toArray // 30 59 | 30 13 ecPublicKey prime256v1 | 03 42 00 04 x y
    def tlv(tag: Int, c: Array[Byte]): Array[Byte] = Array(tag.toByte, c.length.toByte) ++ c
    val compressed = tlv(0x30, full.slice(2, 23) ++ tlv(0x03, Array[Byte](0, if (full.last & 1) == 1 then 3 else 2) ++ full.slice(27, 59)))
    val read = got(PublicKey.parse(P256)(SPKI(Slice.of(compressed))))
    assertEquals(read.verify(bytes("m"), pair.privateKey.sign(bytes("m"))), Right(()))
    assertEquals(read.spki.toSlice.toArray.toList, full.toList)
    assert(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(compressed))).isRight)
  }

  test("a compressed P-256 x with no root on the curve is NotOnCurve") {
    val p = java.math.BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    val b = java.math.BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    val half = p.subtract(java.math.BigInteger.ONE).nn.shiftRight(1).nn
    def residue(x: java.math.BigInteger) =
      x.pow(3)
        .nn
        .subtract(x.multiply(java.math.BigInteger.valueOf(3)))
        .nn
        .add(b)
        .nn
        .mod(p)
        .nn
        .modPow(half, p)
        .nn
        .compareTo(java.math.BigInteger.ONE) == 0
    val noRoot = Iterator.from(1).map(i => java.math.BigInteger.valueOf(i.toLong)).find(x => !residue(x)).getOrElse(java.math.BigInteger.ONE)
    val x =
      val raw = noRoot.toByteArray.nn; Array.fill[Byte](32 - raw.length)(0) ++ raw
    val full = P256.generate().publicKey.spki.toSlice.toArray
    def tlv(tag: Int, c: Array[Byte]): Array[Byte] = Array(tag.toByte, c.length.toByte) ++ c
    val spki = tlv(0x30, full.slice(2, 23) ++ tlv(0x03, Array[Byte](0, 2) ++ x))
    assertEquals(PublicKey.parse(P256)(SPKI(Slice.of(spki))).map(_ => ()), Left(InvalidKey.NotOnCurve))
  }
end KeyDoorsSuite
