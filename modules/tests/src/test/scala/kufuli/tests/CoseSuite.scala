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
import boilerplate.codec

import kufuli.*
import kufuli.jose.*
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

/** COSE: keys, COSE_Sign (RFC 9052 C.1.2), COSE_Sign1, and C2PA 2.4's claim signature over it. */
class CoseSuite extends munit.FunSuite:

  private def ec[C <: Curve](curve: String, x: String, y: String)(pick: ImportedPublicKey => Option[PublicKey[C]]): PublicKey[C] =
    pick(got(ImportedPublicKey.parse(SPKI(Slice.of(JoseProbe.ecSpki(curve, unhex(x), unhex(y))))))).getOrElse(fail(s"not a $curve key"))
  private val multi = JoseProbe.multipleSigners(unhex(cose_sign_prot1), unhex(cose_sign_sig1), unhex(cose_sign_prot2), unhex(cose_sign_sig2))
  private val p256 = ec("P-256", cose_sign_p256_x, cose_sign_p256_y) {
    case ImportedPublicKey.P256(k) => Some(k)
    case _                         => None
  }
  private val p521 = ec("P-521", cose_sign_p521_x, cose_sign_p521_y) {
    case ImportedPublicKey.P521(k) => Some(k)
    case _                         => None
  }
  private val leaf = P256.generate()
  private val chain =
    List(Bytes("end-entity certificate DER".getBytes("UTF-8").nn), Bytes("intermediate CA certificate DER".getBytes("UTF-8").nn))
  private val claim = bytes("a C2PA claim")
  private val c2pa = CoseSign1.prepare(CoseAlg.ES256, claim, chain)
  private val sig1 = leaf.privateKey.sign(c2pa.input, CoseAlg.ES256.scheme).bytes
  private val token = Bytes("an RFC 3161 TimeStampToken".getBytes("UTF-8").nn)
  private val ocspResponse = Bytes("an OCSP response".getBytes("UTF-8").nn)
  private val unprotected = CoseSign1.Unprotected(Some(token), List(ocspResponse))
  private val stamped = c2pa.complete(sig1, unprotected)
  // RFC 8949 by hand, apart from kufuli's encoder.
  private def head(major: Int, n: Int): Array[Byte] =
    if n < 24 then Array((major | n).toByte)
    else if n < 256 then Array((major | 24).toByte, n.toByte)
    else Array((major | 25).toByte, (n >> 8).toByte, n.toByte)
  private def bstr(b: Array[Byte]): Array[Byte] = head(0x40, b.length) ++ b
  private val protectedHeader = Array[Byte](0xa2.toByte, 0x01, 0x26, 0x18, 0x21, 0x82.toByte) ++ chain.flatMap(c => bstr(c.toArray))
  private def counterInputOver(field: Array[Byte]): List[Byte] =
    (Array(0x84.toByte, 0x70.toByte) ++ "CounterSignature".getBytes("UTF-8").nn ++ bstr(protectedHeader) ++ Array(0x40.toByte) ++ bstr(
      field
    )).toList
  // [protected bstr, {}, nil, h''] by hand: the parse reads the header, so no signature is needed.
  private def bareSign1(prot: String) = unhex("8458" + f"${prot.length / 2}%02x" + prot + "a0f640")
  private def withUnprotected(unprotectedHex: String): Array[Byte] =
    Array(0xd2.toByte, 0x84.toByte) ++ bstr(protectedHeader) ++ unhex(unprotectedHex) ++ Array(0xf6.toByte) ++ bstr(sig1.toArray)
  private val sigTst2 = "67" + "73696754737432"
  private val tstTokens = "69" + "747374546f6b656e73"
  private val rVals = "65" + "7256616c73"
  private val ocspValsLabel = "68" + "6f63737056616c73"
  private def verifies(m: CoseSign1.Message): Boolean = m.verify(CoseAlg.ES256, leaf.publicKey, Some(claim)).isRight
  private def chunked(b: Array[Byte]): Array[Byte] = Array(0x5f.toByte) ++ bstr(b.take(1)) ++ bstr(b.drop(1)) ++ Array(0xff.toByte)
  private def coseSign1Of(prot: Array[Byte], payload: Array[Byte], signature: Array[Byte]): Array[Byte] =
    Array(0xd2.toByte, 0x84.toByte) ++ prot ++ unhex("a0") ++ payload ++ signature
  private val nilPayload = Array(0xf6.toByte)
  private val ed = Ed25519.generate()
  private val manifest = bytes("manifest")
  // COSE keys built by hand, so each case states the encoding it asserts about.
  private def cbstr(b: Array[Byte]): Array[Byte] =
    if b.length < 24 then Array((0x40 | b.length).toByte) ++ b else Array(0x58.toByte, b.length.toByte) ++ b
  private def uint(n: Int): Array[Byte] = if n < 24 then Array(n.toByte) else Array(0x18.toByte, n.toByte)
  private def nint(n: Int): Array[Byte] = Array((0x20 | (-1 - n)).toByte)
  private def cmap(entries: Array[Byte]*): Array[Byte] =
    Array((0xa0 | entries.length).toByte) ++ entries.foldLeft(Array.emptyByteArray)(_ ++ _)
  private def ec2(x: Array[Byte], y: Array[Byte]): Array[Byte] =
    cmap(uint(1) ++ uint(2), nint(-1) ++ uint(1), nint(-2) ++ cbstr(x), nint(-3) ++ cbstr(y))
  private val p256Key = P256.generate()
  private val p256Point = got(kufuli.DER.spkiBits(p256Key.publicKey.spki.toSlice)).toArray.tail
  private val p256x = p256Point.take(32)
  private val p256y = p256Point.drop(32)

  test("RFC 9052 C.1.2 rebuilt from its parts is the RFC's 277 bytes, and both signers verify under C.7.1's keys") {
    assertEquals(multi.length, 277)
    val m = got(CoseSign.parse(Slice.of(multi)))
    assertEquals(m.signatures.map(_.kid.map(k => new String(k.toArray, "UTF-8"))), List(Some("11"), Some("bilbo.baggins@hobbiton.example")))
    assertEquals(m.verify(0, CoseAlg.ES256, p256), Right(()))
    assertEquals(m.verify(1, CoseAlg.ES512, p521), Right(()))
  }

  test("RFC 9052 C.1.2 with its payload changed is BadSignature") {
    val tampered = multi.clone
    tampered(tampered.indexOfSlice("content".getBytes("UTF-8").nn)) = 'k'.toByte
    assertEquals(CoseSign.parse(Slice.of(tampered)).flatMap(_.verify(0, CoseAlg.ES256, p256)), Left(Rejected.BadSignature))
  }

  test("C2PA's claim signature is COSE_Sign1_Tagged with a nil payload and the chain protected, and verifies over the claim") {
    val signed = c2pa.complete(sig1)
    assertEquals(signed.toArray.head, 0xd2.toByte)
    val m = got(CoseSign1.parse(signed.toSlice))
    assertEquals((m.payload, m.x5chain), (None, chain))
    assert(verifies(m))
  }

  test("one certificate rides as a byte string, read back as a chain of one") {
    val one = CoseSign1.prepare(CoseAlg.ES256, claim, chain.take(1))
    assertEquals(CoseSign1.parse(one.complete(leaf.privateKey.sign(one.input, CoseAlg.ES256.scheme).bytes).toSlice).map(_.x5chain),
                 Right(chain.take(1))
    )
  }

  test("x5chain under the string label is read, and with both labels 33 is taken") {
    val stringLabel = "a2" + "0126" + "67" + "783563686169" + "6e" + "420102"
    val bothLabels = "a3" + "0126" + "1821" + "420303" + "67" + "783563686169" + "6e" + "420102"
    assertEquals(CoseSign1.parse(Slice.of(bareSign1(stringLabel))).map(_.x5chain.map(_.toArray.toList)), Right(List(List[Byte](1, 2))))
    assertEquals(CoseSign1.parse(Slice.of(bareSign1(bothLabels))).map(_.x5chain.map(_.toArray.toList)), Right(List(List[Byte](3, 3))))
  }

  test("a protected header naming alg twice is Malformed") {
    assertEquals(CoseSign1.parse(Slice.of(bareSign1("a2" + "0126" + "0127"))).map(_ => ()), Left(Rejected.Malformed))
  }

  test("a CBOR map of 32,768 labels of one String hash reads whole, and one naming a label twice is refused") {
    // 60-octet byte-string labels of fifteen four-octet blocks, each 77a07f6e or 93c807a8: the two blocks' hex texts
    // share one String hash, and the hash is linear in concatenation, so every sequence of them does.
    val blocks = List("77a07f6e", "93c807a8")
    val count = 1 << 15
    def label(i: Int): String = "583c" + (0 until 15).map(j => blocks((i >> j) & 1)).mkString
    val wide = unhex("b9" + f"$count%04x" + (0 until count).map(i => label(i) + "00").mkString)
    val twice = unhex("b9" + f"$count%04x" + (0 until count).map(i => label(math.min(i, count - 2)) + "00").mkString)
    val started = System.nanoTime()
    val read = JoseProbe.decodes(wide)
    println(s"a CBOR map of $count labels of one String hash read in ${(System.nanoTime() - started) / 1000000} ms")
    assert(read)
    assert(!JoseProbe.decodes(twice))
  }

  test("a COSE_Sign1 nesting 20 levels in its unprotected header is Malformed, and 8 levels parse") {
    def deep(n: Int) = unhex("8443" + "a10126" + "a1" + "1863" + "81" * n + "80" + "f640")
    assertEquals(CoseSign1.parse(Slice.of(deep(20))).map(_ => ()), Left(Rejected.Malformed))
    assert(CoseSign1.parse(Slice.of(deep(8))).isRight)
  }

  test("COSE_Sign1 under PS384 and PS512 signs and verifies") {
    val rsa = RSA.generate(RSA.bits(2048))
    List(CoseAlg.PS384, CoseAlg.PS512).foreach { alg =>
      val u = CoseSign1.prepare(alg, claim, detached = false)
      val m = u.complete(rsa.privateKey.sign(u.input, alg.scheme).bytes)
      assertEquals(CoseSign1.parse(m.toSlice).flatMap(_.verify(alg, rsa.publicKey, None)), Right(()))
    }
  }

  test("COSE_Sign1 messages another implementation signed under PS384 and PS512 verify, and a changed payload is refused") {
    import Vectors.*
    val key = got(PublicKey.parse(RSA)(SPKI(hex(pss_rsa_spki))))
    List((CoseAlg.PS384, pss_cose_ps384, pss_cose_ps384_changed), (CoseAlg.PS512, pss_cose_ps512, pss_cose_ps512_changed)).foreach {
      (alg, signed, changed) =>
        assertEquals(CoseSign1.parse(hex(signed)).flatMap(_.verify(alg, key, None)), Right(()), alg.toString)
        assert(CoseSign1.parse(hex(changed)).flatMap(_.verify(alg, key, None)).isLeft, alg.toString)
    }
  }

  test("a v2 time-stamp's input is the CounterSignature structure over the signature as a byte string") {
    assertEquals(c2pa.timeStampInput(sig1).toArray.toList, counterInputOver(bstr(sig1.toArray)))
  }

  test("a claim signature completed with its time-stamp and OCSP response reads them back and verifies") {
    val m = got(CoseSign1.parse(stamped.toSlice))
    assertEquals(m.timeStamps, List(CoseSign1.TimeStamp.V2(token)))
    assertEquals(m.ocsp, List(ocspResponse))
    assert(verifies(m))
    assertEquals(m.timeStampInput(m.timeStamps.head, None).map(_.toArray.toList), Right(counterInputOver(bstr(sig1.toArray))))
    assertEquals(m.unreadable, Nil)
  }

  test("a claim signature fills every reserved size exactly, across each length class of its padding") {
    val bare = stamped.toArray.length
    val sizes = (bare to bare + 300).toList.filterNot(r => r > bare && r < bare + 5) ++ (65541 to 65545).map(bare + _)
    sizes.foreach { r =>
      val filled = got(c2pa.complete(sig1, unprotected, r))
      assertEquals(filled.toArray.length, r)
      val m = got(CoseSign1.parse(filled.toSlice))
      assertEquals(m.timeStamps, List(CoseSign1.TimeStamp.V2(token)))
      assert(verifies(m), s"reserved $r")
    }
  }

  test("a reservation the structure cannot fill is ReservedTooSmall, naming the size to reserve") {
    val bare = stamped.toArray.length
    assertEquals(c2pa.complete(sig1, unprotected, bare - 1).map(_ => ()), Left(ReservedTooSmall(bare)))
    (1 to 4).foreach(d => assertEquals(c2pa.complete(sig1, unprotected, bare + d).map(_ => ()), Left(ReservedTooSmall(bare + 5))))
  }

  test("C2PA's temporary claim signature holds exactly the size reserved, always holds pad, and is no signature") {
    val placeholder = got(CoseSign1.placeholder(25000))
    assertEquals((placeholder.toArray.length, placeholder.toArray.head, CoseSign1.parse(placeholder.toSlice).isLeft),
                 (25000, 0xd2.toByte, true)
    )
    assertEquals(CoseSign1.placeholder(11).map(_.toArray.toList), Right(unhex("d28440a163706164" + "40" + "f640").toList))
    assertEquals(CoseSign1.placeholder(6).map(_ => ()), Left(ReservedTooSmall(11)))
    assertEquals(CoseSign1.placeholder(10).map(_ => ()), Left(ReservedTooSmall(11)))
  }

  test("an x5chain in the unprotected header is read apart from the protected one, as an mdoc carries it") {
    val m = got(CoseSign1.parse(Slice.of(unhex("8443a10126" + "a1" + "1821" + "420102" + "f640"))))
    assertEquals((m.x5chain, m.unprotectedX5chain.map(_.toArray.toList)), (Nil, List(List[Byte](1, 2))))
  }

  test("a v1 time-stamp is read, its input the CounterSignature structure over the payload") {
    val v1 = unhex(
      "8443a10126" + "a1" + "66" + "736967547374" + "a1" + "69" + "747374546f6b656e73" + "81" + "a1" + "63" + "76616c" + "420102" + "f640"
    )
    val expected =
      Array(0x84.toByte, 0x70.toByte) ++ "CounterSignature".getBytes("UTF-8").nn ++ bstr(unhex("a10126")) ++ Array(0x40.toByte) ++ bstr(
        claim.toArray
      )
    val m = got(CoseSign1.parse(Slice.of(v1)))
    m.timeStamps match
      case List(t @ CoseSign1.TimeStamp.V1(r)) =>
        assertEquals(r.toArray.toList, List[Byte](1, 2))
        assertEquals(m.timeStampInput(t, Some(claim)).map(_.toArray.toList), Right(expected.toList))
      case other => fail(s"expected one v1 time-stamp, got $other")
  }

  test("an unsigned parameter that is not well formed is named unreadable, and the signature still verifies") {
    List(
      "a1" + sigTst2 + "a1" + tstTokens + "80" -> CoseSign1.Parameter.SigTst2,
      "a1" + sigTst2 + "a1" + tstTokens + "81" + "a0" -> CoseSign1.Parameter.SigTst2,
      "a1" + sigTst2 + "01" -> CoseSign1.Parameter.SigTst2,
      "a1" + rVals + "a0" -> CoseSign1.Parameter.RVals,
      "a1" + rVals + "a1" + ocspValsLabel + "80" -> CoseSign1.Parameter.RVals,
      "a1" + "1821" + "01" -> CoseSign1.Parameter.X5chain
    ).foreach { (hex, parameter) =>
      val m = got(CoseSign1.parse(Slice.of(withUnprotected(hex))))
      assertEquals((m.unreadable, m.timeStamps, m.ocsp), (List(parameter), Nil, Nil), hex)
      assert(verifies(m), hex)
    }
  }

  test("an unprotected bucket that is not a map is Malformed") {
    assertEquals(CoseSign1.parse(Slice.of(unhex("8443a10126" + "80" + "f640"))).map(_ => ()), Left(Rejected.Malformed))
  }

  test("a float, a nested duplicate, an indefinite length or non-UTF-8 text inside an unsigned parameter names it unreadable") {
    List(
      "a1" + sigTst2 + "f93c00" -> List(CoseSign1.Parameter.SigTst2),
      "a1" + rVals + "a2" + ocspValsLabel + "80" + ocspValsLabel + "80" -> List(CoseSign1.Parameter.RVals),
      "a1" + sigTst2 + "a1" + tstTokens + "9fff" -> List(CoseSign1.Parameter.SigTst2),
      "a1" + sigTst2 + "61ff" -> List(CoseSign1.Parameter.SigTst2),
      "a1" + "1863" + "f7" -> Nil
    ).foreach { (hex, parameters) =>
      val m = got(CoseSign1.parse(Slice.of(withUnprotected(hex))))
      assertEquals(m.unreadable, parameters, hex)
      assert(verifies(m), hex)
    }
  }

  test("ill-formed CBOR in the unprotected map, or a label it names twice, refuses the message") {
    assertEquals(CoseSign1.parse(Slice.of(withUnprotected("a1" + sigTst2 + "1c"))).map(_ => ()), Left(Rejected.Malformed))
    assertEquals(CoseSign1.parse(Slice.of(withUnprotected("a2" + "1863" + "01" + "1863" + "02"))).map(_ => ()), Left(Rejected.Malformed))
  }

  test("an outer array or unprotected map of indefinite length reads and verifies, and a fifth item is refused") {
    def indefinite(unprotectedHex: String, extra: String): Array[Byte] =
      Array(0xd2.toByte, 0x9f.toByte) ++ bstr(protectedHeader) ++ unhex(unprotectedHex) ++ Array(0xf6.toByte) ++ bstr(sig1.toArray) ++ unhex(
        extra + "ff"
      )
    val emptyMap = got(CoseSign1.parse(Slice.of(withUnprotected("bf" + "ff"))))
    assertEquals(emptyMap.unreadable, Nil)
    assert(verifies(emptyMap))
    assertEquals(CoseSign1.parse(Slice.of(withUnprotected("bf" + sigTst2 + "01" + "ff"))).map(_.unreadable),
                 Right(List(CoseSign1.Parameter.SigTst2))
    )
    assert(CoseSign1.parse(Slice.of(indefinite("a0", ""))).exists(verifies))
    assertEquals(CoseSign1.parse(Slice.of(indefinite("a0", "f6"))).map(_ => ()), Left(Rejected.Malformed))
  }

  test("a protected header, payload or signature as a byte string of indefinite length reads and verifies") {
    assert(CoseSign1.parse(Slice.of(coseSign1Of(chunked(protectedHeader), nilPayload, bstr(sig1.toArray)))).exists(verifies))
    assertEquals(
      CoseSign1
        .parse(Slice.of(coseSign1Of(bstr(protectedHeader), chunked(claim.toArray), bstr(sig1.toArray))))
        .flatMap(_.verify(CoseAlg.ES256, leaf.publicKey, None)),
      Right(())
    )
    assert(CoseSign1.parse(Slice.of(coseSign1Of(bstr(protectedHeader), nilPayload, chunked(sig1.toArray)))).exists(verifies))
  }

  test("an indefinite byte string holding a text chunk or a chunk of indefinite length refuses the message") {
    val textChunk = Array(0x5f.toByte) ++ head(0x60, protectedHeader.length) ++ protectedHeader ++ Array(0xff.toByte)
    val nested = Array(0x5f.toByte, 0x5f.toByte) ++ bstr(protectedHeader) ++ Array(0xff.toByte, 0xff.toByte)
    assertEquals(CoseSign1.parse(Slice.of(coseSign1Of(textChunk, nilPayload, bstr(sig1.toArray)))).map(_ => ()), Left(Rejected.Malformed))
    assertEquals(CoseSign1.parse(Slice.of(coseSign1Of(nested, nilPayload, bstr(sig1.toArray)))).map(_ => ()), Left(Rejected.Malformed))
  }

  test("a v2 time-stamp's input is the signature field as serialized, definite or indefinite, its head included") {
    val stampedUnprotected = unhex("a1" + sigTst2 + "a1" + tstTokens + "81" + "a1" + "63" + "76616c" + "420102")
    List(bstr(sig1.toArray), chunked(sig1.toArray)).foreach { field =>
      val m =
        got(CoseSign1.parse(Slice.of(Array(0xd2.toByte, 0x84.toByte) ++ bstr(protectedHeader) ++ stampedUnprotected ++ nilPayload ++ field)))
      m.timeStamps match
        case List(t @ CoseSign1.TimeStamp.V2(_)) =>
          assertEquals(m.timeStampInput(t, None).map(_.toArray.toList), Right(counterInputOver(field)))
        case other => fail(s"expected one v2 time-stamp, got $other")
    }
  }

  test("ES256 by a P-384 key verifies under the certificate's key; an Ed25519 key is KeyAlgorithmMismatch; another claim is BadSignature") {
    val p384Leaf = P384.generate()
    val es256 = CoseSign1.prepare(CoseAlg.ES256, claim, chain)
    val m = got(CoseSign1.parse(es256.complete(p384Leaf.privateKey.sign(es256.input, Scheme.ECDSA[P384](SHA256)).bytes).toSlice))
    assertEquals(m.verify(ImportedPublicKey.P384(p384Leaf.publicKey), Some(claim)), Right(()))
    assertEquals(m.verify(ImportedPublicKey.Ed25519(Ed25519.generate().publicKey), Some(claim)), Left(Rejected.KeyAlgorithmMismatch))
    assertEquals(m.verify(ImportedPublicKey.P384(p384Leaf.publicKey), Some(bytes("another claim"))), Left(Rejected.BadSignature))
  }

  test("a COSE EC2 key on curve 8 reads to the secp256k1 arm where served, and is Unsupported where not") {
    val served = !TestPlatform.absentFamilies.contains("Secp256k1")
    val x = got(codec.Base64Url.decode(k256_jwk_x))
    val y = got(codec.Base64Url.decode(k256_jwk_y))
    val key = Array[Byte](0xa4.toByte, 0x01, 0x02, 0x20, 0x08, 0x21, 0x58, 0x20) ++ x ++ Array[Byte](0x22, 0x58, 0x20) ++ y
    CoseKey.parse(Slice.of(key)).map(_.key) match
      case Right(ImportedPublicKey.Secp256k1(_)) => assert(served)
      case Left(InvalidKey.Unsupported)          => assert(!served)
      case other                                 => fail(s"unexpected $other")
  }

  test("COSE_Sign1 detached verifies over its payload, is BadSignature over another, and UntrustedAlgorithm under another alg") {
    val sign1 = CoseSign1.sign(CoseAlg.Ed25519, ed.privateKey, manifest, detached = true)
    assertEquals(CoseSign1.parse(sign1.toSlice).flatMap(_.verify(CoseAlg.Ed25519, ed.publicKey, Some(manifest))), Right(()))
    assertEquals(CoseSign1.parse(sign1.toSlice).flatMap(_.verify(CoseAlg.Ed25519, ed.publicKey, Some(bytes("x")))),
                 Left(Rejected.BadSignature)
    )
    assertEquals(CoseSign1.parse(sign1.toSlice).flatMap(_.verify(CoseAlg.EdDSA, ed.publicKey, Some(manifest))),
                 Left(Rejected.UntrustedAlgorithm)
    )
  }

  test("COSE_Sign1 ES512 attached verifies and gives back its payload, and one prepared then completed verifies") {
    val ec = P521.generate()
    val attached = CoseSign1.sign(CoseAlg.ES512, ec.privateKey, manifest, detached = false)
    val m = got(CoseSign1.parse(attached.toSlice))
    assertEquals(m.verify(CoseAlg.ES512, ec.publicKey, None), Right(()))
    assertEquals(m.payload.map(_.toSlice.toArray.toList), Some(manifest.toArray.toList))
    val u = CoseSign1.prepare(CoseAlg.Ed25519, manifest, detached = true)
    assertEquals(
      CoseSign1.parse(u.complete(ed.privateKey.sign(u.input).bytes).toSlice).flatMap(_.verify(CoseAlg.Ed25519, ed.publicKey, Some(manifest))),
      Right(())
    )
  }

  test("an EC2 COSE key reads to its curve's arm, and an RSA COSE key without its modulus is Malformed") {
    assert(CoseKey.parse(Slice.of(ec2(p256x, p256y))).map(_.key) match
      case Right(ImportedPublicKey.P256(_)) => true
      case _                                => false)
    assertEquals(CoseKey.parse(Slice.of(cmap(uint(1) ++ uint(3)))).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a COSE key whose label is wider than its value, whose coordinate is off its curve's size, or naming a label twice is refused") {
    // An OKP Ed25519 key whose kty label is the 64-bit 2^32 + 1, which read as 32 bits would be 1, kty.
    val wide = Array(0xa3.toByte, 0x1b.toByte) ++ Array[Byte](0, 0, 0, 1, 0, 0, 0, 1) ++ uint(1) ++ (nint(-1) ++ uint(6)) ++
      (nint(-2) ++ cbstr(ed.publicKey.raw.toSlice.toArray))
    assertEquals(CoseKey.parse(Slice.of(wide)).map(_ => ()), Left(InvalidKey.Unsupported))
    // 379G on P-256, whose x begins with a zero octet: with that octet dropped, or a zero put before y, the key is refused,
    // never repaired.
    val x = unhex("005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a")
    val y = unhex("bb4c85a3d8ea29efaafa24406912dd84d5b14dc32bf656ef6c6bd58a5d943f92")
    assert(CoseKey.parse(Slice.of(ec2(x, y))).isRight)
    assert(CoseKey.parse(Slice.of(ec2(x.drop(1), y))).isLeft)
    assert(CoseKey.parse(Slice.of(ec2(x, Array[Byte](0) ++ y))).isLeft)
    // A complete EC2 key naming kty twice.
    val repeated = Array(0xa5.toByte) ++ (uint(1) ++ uint(2)) ++ (uint(1) ++ uint(2)) ++ (nint(-1) ++ uint(1)) ++ (nint(-2) ++ cbstr(x)) ++
      (nint(-3) ++ cbstr(y))
    assertEquals(CoseKey.parse(Slice.of(repeated)).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a COSE key with data after it gives the key and the octets it took, and the key verifies its holder's signature") {
    val okp = Array[Byte](0xa4.toByte, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20) ++ ed.publicKey.raw.toSlice.toArray
    val parsed = got(CoseKey.parse(Slice.of(okp ++ Array[Byte](0xa1.toByte, 0x63, 'e', 'x', 't', 0xf5.toByte))))
    assertEquals(parsed.consumed, okp.length)
    parsed.key match
      case ImportedPublicKey.Ed25519(k) => assertEquals(k.verify(bytes("c"), ed.privateKey.sign(bytes("c"))), Right(()))
      case other                        => fail(s"expected Ed25519, got $other")
  }

  test("an OKP COSE key on the X25519 curve reads as X25519, not Ed25519") {
    val okp =
      Array[Byte](0xa4.toByte, 0x01, 0x01, 0x03, 0x27, 0x20, 0x04, 0x21, 0x58, 0x20) ++ X25519.generate().publicKey.raw.toSlice.toArray
    assert(CoseKey.parse(Slice.of(okp)).map(_.key) match
      case Right(ImportedPublicKey.X25519(_)) => true
      case _                                  => false)
  }

  test("an AKP COSE key for ML-DSA-44 and ML-DSA-87 reads to its arm") {
    List(
      (44, Array[Byte](0x38, 0x2f), MLDSA44.generate().publicKey.raw.toSlice.toArray),
      (87, Array[Byte](0x38, 0x31), MLDSA87.generate().publicKey.raw.toSlice.toArray)
    ).foreach { (level, alg, pub) =>
      val akp =
        Array[Byte](0xa3.toByte, 0x01, 0x07, 0x03) ++ alg ++ Array[Byte](0x20, 0x59, (pub.length >> 8).toByte, pub.length.toByte) ++ pub
      assertEquals(
        CoseKey.parse(Slice.of(akp)).map(k => hexOf(k.key.spki.toSlice)),
        ImportedPublicKey.parse(SPKI(Slice.of(Probe.mldsaSpki(level, pub)))).map(k => hexOf(k.spki.toSlice))
      )
    }
  }

  test("a COSE_Sign1 with an empty or one-byte signature is BadSignature for Ed25519, ML-DSA-65 and ES256, never a raise") {
    val ml = MLDSA65.generate()
    val ec256 = P256.generate()
    List(Array.emptyByteArray, Array[Byte](1)).foreach { sig =>
      val e = CoseSign1.prepare(CoseAlg.Ed25519, manifest, detached = false)
      val m = CoseSign1.prepare(CoseAlg.MLDSA65, manifest, detached = false)
      val c = CoseSign1.prepare(CoseAlg.ES256, manifest, detached = false)
      List(
        Try(CoseSign1.parse(e.complete(Bytes(sig)).toSlice).flatMap(_.verify(CoseAlg.Ed25519, ed.publicKey, None))),
        Try(CoseSign1.parse(m.complete(Bytes(sig)).toSlice).flatMap(_.verify(CoseAlg.MLDSA65, ml.publicKey, None))),
        Try(CoseSign1.parse(c.complete(Bytes(sig)).toSlice).flatMap(_.verify(CoseAlg.ES256, ec256.publicKey, None)))
      ).foreach(r => assertEquals(r.toOption, Some(Left(Rejected.BadSignature))))
    }
  }
end CoseSuite
