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
import boilerplate.codec.Base64Url
import cats.effect.IO
import cats.syntax.all.*

import kufuli.*
import kufuli.jose.*
import kufuli.tests.support.*
import kufuli.x509 as x5

class HardeningSuite extends munit.CatsEffectSuite:

  // A stapled OCSP response built and signed exactly as a responder would, so the suite asserts the
  // verified contract rather than the parser alone.
  private val oidBasic = tlv(0x06, Array[Byte](0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1)) // 1.3.6.1.5.5.7.48.1.1
  private val oidSha256Alg = seq(tlv(0x06, Array[Byte](0x60, 0x86.toByte, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)))
  private val ocspSigning = Array[Byte](0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09)

  private def tlv(tag: Int, content: Array[Byte]): Array[Byte] = x509fixtures.tlv(tag, content)
  private def seq(parts: Array[Byte]*): Array[Byte] = x509fixtures.seq(parts*)
  private def gtime(v: String): Array[Byte] = tlv(0x18, v.getBytes("US-ASCII"))

  private val anyCert = x5.Certificate
    .parse("""-----BEGIN CERTIFICATE-----
MIIBkzCCATmgAwIBAgIUfBid6gGHCJh1s5LsbQsDwQrulv0wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI2MDcxMjAxMzUwOVoXDTM2MDcw
OTAxMzUwOVowFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAE6IPTCA5KGi40r1Kj3txg9G7mlEuIVA+h7P3h/j+iG0oHs3Co
uTPzSXs7eiHzd3b6m42+My8SQAWABQiXTHzzU6NjMGEwHQYDVR0OBBYEFHbVnKgI
ae/yr3ZL82d1voI8lNsEMB8GA1UdIwQYMBaAFHbVnKgIae/yr3ZL82d1voI8lNsE
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gA
MEUCIEnpuq4bw9fVKuLP7zblcT+5wECACp3ldG+lLjMbM/imAiEA8rG96I+Xrhmz
nDMs9Kp6zwtMzwY2stmLBVOUBGMX780=
-----END CERTIFICATE-----""")
    .toOption
    .get

  private val ecPublicKey = unhex("2a8648ce3d0201")
  private val prime256v1 = unhex("2a8648ce3d030107")
  private val rsaEncryption = unhex("2a864886f70d010101")

  private val ocspAt = 1_800_000_000L
  private val thisUpdate = "20270101000000Z"

  private val statusGood = Array[Byte](0x80.toByte, 0x00) // good [0] IMPLICIT NULL
  private val statusUnknown = Array[Byte](0x82.toByte, 0x00) // unknown [2] IMPLICIT NULL
  private val statusRevoked = tlv(0xa1, gtime("20260601000000Z")) // revoked [1] { revocationTime }

  // certID over SHA-256 of the leaf's issuer name and the issuer's public key, plus the leaf serial.
  private def certIdOf(issuerName: Array[Byte], issuerSpki: Array[Byte], serial: Array[Byte]): IO[Array[Byte]] =
    IO.delay {
      val nameHash = SHA256.digest(Slice.of(issuerName))
      val keyBits = issuerSpki.drop(issuerSpki.length - 32) // Ed25519 SPKI: the trailing 32 key octets
      val keyHash = SHA256.digest(Slice.of(keyBits))
      seq(oidSha256Alg, tlv(0x04, nameHash.toSlice.toArray), tlv(0x04, keyHash.toSlice.toArray), tlv(0x02, serial))
    }

  private def response(
    certId: Array[Byte],
    certStatus: Array[Byte],
    signer: PrivateKey[Ed25519],
    certs: List[Array[Byte]]
  ): IO[Array[Byte]] =
    window(certId, certStatus, signer, thisUpdate, None, certs)

  private def window(
    certId: Array[Byte],
    certStatus: Array[Byte],
    signer: PrivateKey[Ed25519],
    from: String,
    until: Option[String]
  ): IO[Array[Byte]] = window(certId, certStatus, signer, from, until, Nil)

  private def window(
    certId: Array[Byte],
    certStatus: Array[Byte],
    signer: PrivateKey[Ed25519],
    from: String,
    until: Option[String],
    certs: List[Array[Byte]]
  ): IO[Array[Byte]] =
    val single = seq((List(certId, certStatus, gtime(from)) ++ until.map(u => tlv(0xa0, gtime(u))))*)
    assemble(seq(single), from, signer, edAlgorithm, certs)

  // Several SingleResponse entries under one signature, as a batching responder emits.
  private def entries(rows: List[(Array[Byte], Array[Byte])], signer: PrivateKey[Ed25519]): IO[Array[Byte]] =
    val singles = rows.map((certId, status) => seq(certId, status, gtime(thisUpdate)))
    assemble(seq(singles*), thisUpdate, signer, edAlgorithm, Nil)

  // A response whose signatureAlgorithm is the caller's, so a structure kufuli parses can still
  // name an algorithm it does not implement.
  private def signedWith(
    certId: Array[Byte],
    certStatus: Array[Byte],
    signer: PrivateKey[Ed25519],
    algorithm: Array[Byte]
  ): IO[Array[Byte]] =
    assemble(seq(seq(certId, certStatus, gtime(thisUpdate))), thisUpdate, signer, algorithm, Nil)

  private val edAlgorithm = seq(x509fixtures.oid(x509fixtures.edOid))

  private def assemble(
    responses: Array[Byte],
    producedAt: String,
    signer: PrivateKey[Ed25519],
    algorithm: Array[Byte],
    certs: List[Array[Byte]]
  ): IO[Array[Byte]] =
    val responderId = tlv(0xa2, tlv(0x04, Array[Byte](1, 2, 3, 4))) // byKey [2] KeyHash
    val responseData = seq(responderId, gtime(producedAt), responses)
    IO.delay {
      val sig = signer.sign(Slice.of(responseData))
      val carried = if certs.isEmpty then Array.emptyByteArray else tlv(0xa0, seq(certs*))
      val basic = seq(responseData, algorithm, tlv(0x03, Array[Byte](0) ++ sig.toSlice.toArray), carried)
      seq(tlv(0x0a, Array[Byte](0)), tlv(0xa0, seq(oidBasic, tlv(0x04, basic))))
    }
  end assemble

  private type Staple = (
    issued: x509fixtures.Issued,
    ca: x5.Certificate,
    leaf: x5.Certificate,
    certId: Array[Byte],
    caName: Array[Byte],
    caSpki: Array[Byte]
  )

  private def staple: IO[Staple] =
    for
      ca <- x509fixtures.selfSigned("OCSP Root", List(x509fixtures.caTrue, x509fixtures.certSign))
      leaf <- x509fixtures.issuedBy(ca, 7, "leaf.example", List(x509fixtures.endEntity, x509fixtures.san("leaf.example")))
      caCert <- x509fixtures.parsed(ca.der)
      leafCert <- x509fixtures.parsed(leaf.der)
      caKey <- expectRight("ca key")(caCert.publicKey)
      caSpki <- caKey match
                  case ImportedPublicKey.Ed25519(k) => IO.delay(k.spki.toSlice.toArray)
                  case other                        => IO.raiseError(new AssertionError(s"expected an Ed25519 CA, got $other"))
      caName = x509fixtures.name("OCSP Root")
      certId <- certIdOf(caName, caSpki, Array[Byte](7))
    yield (issued = ca, ca = caCert, leaf = leafCert, certId = certId, caName = caName, caSpki = caSpki)

  test("OCSP: a verified staple reports its status; a non-successful response asserts nothing") {
    for
      s <- staple
      good <- response(s.certId, statusGood, s.issued.key, Nil)
      g <- x5.OCSP.verifyStapled(good, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(g == Right(x5.OCSP.Status.Good), s"issuer-signed good staple -> Good, got $g")
      revoked <- response(s.certId, statusRevoked, s.issued.key, Nil)
      r <- x5.OCSP.verifyStapled(revoked, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(r.exists { case x5.OCSP.Status.Revoked(_) => true; case _ => false }, s"revoked staple -> Revoked, got $r")
      unknown <- response(s.certId, statusUnknown, s.issued.key, Nil)
      u <- x5.OCSP.verifyStapled(unknown, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(u == Right(x5.OCSP.Status.Unknown), s"unknown staple -> Unknown, got $u")
      t <- x5.OCSP.verifyStapled(seq(tlv(0x0a, Array[Byte](3))), s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(t == Right(x5.OCSP.Status.Unknown), s"tryLater -> Unknown, got $t")
      m <- x5.OCSP.verifyStapled(Array[Byte](1, 2, 3), s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(m == Left(x5.PathInvalid.MalformedChain), s"garbage -> MalformedChain, got $m")
    yield ()
    end for
  }

  test("OCSP: a staple outside its own update window carries no Good verdict") {
    for
      s <- staple
      fresh <- window(s.certId, statusGood, s.issued.key, "20270101000000Z", Some("20360101000000Z"))
      f <- x5.OCSP.verifyStapled(fresh, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(f == Right(x5.OCSP.Status.Good), s"a current Good staple is honoured, got $f")
      expired <- window(s.certId, statusGood, s.issued.key, "20200101000000Z", Some("20200102000000Z"))
      e <- x5.OCSP.verifyStapled(expired, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(e == Right(x5.OCSP.Status.Unknown), s"a Good staple past nextUpdate -> Unknown, got $e")
      early <- window(s.certId, statusGood, s.issued.key, "20360101000000Z", None)
      y <- x5.OCSP.verifyStapled(early, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(y == Right(x5.OCSP.Status.Unknown), s"a Good staple before thisUpdate -> Unknown, got $y")
      old <- window(s.certId, statusRevoked, s.issued.key, "20200101000000Z", Some("20200102000000Z"))
      o <- x5.OCSP.verifyStapled(old, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(o.exists { case x5.OCSP.Status.Revoked(_) => true; case _ => false }, s"a stale Revoked still stands, got $o")
    yield ()
    end for
  }

  test("OCSP: a forged Good is not evidence - the responder signature is verified") {
    for
      s <- staple
      other <- x509fixtures.selfSigned("Impostor", List(x509fixtures.caTrue, x509fixtures.certSign))
      forged <- response(s.certId, statusGood, other.key, Nil)
      f <- x5.OCSP.verifyStapled(forged, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(f == Left(x5.PathInvalid.BadSignature), s"a staple signed by a stranger -> BadSignature, got $f")
      good <- response(s.certId, statusGood, s.issued.key, Nil)
      tampered = good.updated(good.length - 1, (good(good.length - 1) ^ 0x01).toByte)
      t <- x5.OCSP.verifyStapled(tampered, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(t == Left(x5.PathInvalid.BadSignature), s"a mutated signature -> BadSignature, got $t")
    yield ()
    end for
  }

  test("OCSP: a signed Good about another certificate does not answer for this one") {
    for
      s <- staple
      wrongKey <- certIdOf(s.caName, Array.fill(64)(0.toByte), Array[Byte](7))
      wrongKeyResp <- response(wrongKey, statusGood, s.issued.key, Nil)
      k <- x5.OCSP.verifyStapled(wrongKeyResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(k == Left(x5.PathInvalid.ResponseMismatch), s"a certID naming another issuer key -> ResponseMismatch, got $k")
      wrongName <- certIdOf(x509fixtures.name("Other Root"), s.caSpki, Array[Byte](7))
      wrongNameResp <- response(wrongName, statusGood, s.issued.key, Nil)
      n <- x5.OCSP.verifyStapled(wrongNameResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(n == Left(x5.PathInvalid.ResponseMismatch), s"a certID naming another issuer -> ResponseMismatch, got $n")
      otherSerial <- certIdOf(s.caName, s.caSpki, Array[Byte](8))
      otherResp <- response(otherSerial, statusGood, s.issued.key, Nil)
      o <- x5.OCSP.verifyStapled(otherResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(o == Left(x5.PathInvalid.ResponseMismatch), s"a certID naming another serial -> ResponseMismatch, got $o")
    yield ()
    end for
  }

  test("OCSP: a responder that batches is read whole, and one that answers for nobody here says so") {
    for
      s <- staple
      otherSerial <- certIdOf(s.caName, s.caSpki, Array[Byte](8))
      thirdSerial <- certIdOf(s.caName, s.caSpki, Array[Byte](9))
      batched <- entries(List((otherSerial, statusRevoked), (s.certId, statusGood), (thirdSerial, statusUnknown)), s.issued.key)
      b <- x5.OCSP.verifyStapled(batched, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(b == Right(x5.OCSP.Status.Good), s"the entry naming this leaf decides, whatever its position, got $b")
      revokedHere <- entries(List((otherSerial, statusGood), (s.certId, statusRevoked)), s.issued.key)
      r <- x5.OCSP.verifyStapled(revokedHere, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(r.exists { case x5.OCSP.Status.Revoked(_) => true; case _ => false },
                 s"a neighbour's Good cannot mask this leaf's Revoked, got $r"
           )
      elsewhere <- entries(List((otherSerial, statusGood), (thirdSerial, statusGood)), s.issued.key)
      e <- x5.OCSP.verifyStapled(elsewhere, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(e == Left(x5.PathInvalid.ResponseMismatch), s"a response with no entry for this leaf -> ResponseMismatch, got $e")
    yield ()
    end for
  }

  test("OCSP: a response signed with an algorithm kufuli does not implement says which") {
    for
      s <- staple
      // A conforming BasicOCSPResponse whose signatureAlgorithm names DSA-with-SHA1 (1.2.840.10040.4.3).
      dsa <- signedWith(s.certId, statusGood, s.issued.key, seq(tlv(0x06, Array[Byte](0x2a, 0x86.toByte, 0x48, 0xce.toByte, 0x38, 0x04, 0x03))))
      d <- x5.OCSP.verifyStapled(dsa, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(d == Left(x5.PathInvalid.UnsupportedAlgorithm), s"an unimplemented signature algorithm -> UnsupportedAlgorithm, got $d")
      garbage <- x5.OCSP.verifyStapled(seq(tlv(0x0a, Array[Byte](0)), tlv(0xa0, Array[Byte](1, 2))), s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(garbage == Left(x5.PathInvalid.MalformedChain), s"and an unparseable body stays MalformedChain, got $garbage")
    yield ()
    end for
  }

  test("OCSP: a delegated responder signs only when the issuer marked it for OCSP signing") {
    for
      s <- staple
      plain <- x509fixtures.issuedBy(s.issued, 11, "responder.example", List(x509fixtures.endEntity))
      plainResp <- response(s.certId, statusGood, plain.key, List(plain.der))
      p <- x5.OCSP.verifyStapled(plainResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(p == Left(x5.PathInvalid.BadSignature), s"a carried certificate with no OCSP-signing EKU is not a responder, got $p")
      marked <- x509fixtures.issuedBy(s.issued, 12, "responder.example", List(x509fixtures.endEntity, x509fixtures.eku(ocspSigning)))
      markedResp <- response(s.certId, statusGood, marked.key, List(marked.der))
      d <- x5.OCSP.verifyStapled(markedResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(d == Right(x5.OCSP.Status.Good), s"a delegated responder the issuer marked -> Good, got $d")
      stranger <- x509fixtures.selfSigned("Impostor", List(x509fixtures.caTrue, x509fixtures.certSign))
      unsigned <- x509fixtures.issuedBy(stranger, 13, "responder.example", List(x509fixtures.endEntity, x509fixtures.eku(ocspSigning)))
      unsignedResp <- response(s.certId, statusGood, unsigned.key, List(unsigned.der))
      x <- x5.OCSP.verifyStapled(unsignedResp, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(x == Left(x5.PathInvalid.BadSignature), s"a responder the issuer never signed is not delegated, got $x")
    yield ()
    end for
  }

  test("OCSP: one staple has exactly one encoding") {
    for
      s <- staple
      good <- response(s.certId, statusGood, s.issued.key, Nil)
      clean <- x5.OCSP.verifyStapled(good, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(clean == Right(x5.OCSP.Status.Good), s"the canonical response is honoured, got $clean")
      trailing <- x5.OCSP.verifyStapled(good ++ Array[Byte](0x41, 0x41), s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(trailing == Left(x5.PathInvalid.MalformedChain), s"bytes past the response are refused, got $trailing")
      // responseStatus is a single octet, so a wider ENUMERATED whose first octet is zero is not a
      // second spelling of successful(0).
      wide = seq(tlv(0x0a, Array[Byte](0, 0)), tlv(0xa0, seq(oidBasic, tlv(0x04, seq()))))
      w <- x5.OCSP.verifyStapled(wide, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(w == Left(x5.PathInvalid.MalformedChain), s"a two-octet responseStatus is refused, got $w")
      // good is [0] IMPLICIT NULL, so a status carrying content is a second spelling of a verdict.
      padded <- response(s.certId, Array[Byte](0x80.toByte, 0x01, 0x00), s.issued.key, Nil)
      p <- x5.OCSP.verifyStapled(padded, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(p == Left(x5.PathInvalid.MalformedChain), s"a good status carrying octets is refused, got $p")
    yield ()
    end for
  }

  test("OCSP: a batch beyond the cap is refused whole, and a delegated responder may still decline") {
    for
      s <- staple
      others <- (1 to 64).toList.traverse(i => certIdOf(s.caName, s.caSpki, Array[Byte]((i + 100).toByte)))
      oversize <- entries((others :+ s.certId).map(id => (id, statusGood)), s.issued.key)
      big <- x5.OCSP.verifyStapled(oversize, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(big == Left(x5.PathInvalid.LimitExceeded), s"65 entries -> LimitExceeded, whatever the last one says, got $big")
      marked <- x509fixtures.issuedBy(s.issued, 21, "responder.example", List(x509fixtures.endEntity, x509fixtures.eku(ocspSigning)))
      declined <- response(s.certId, statusUnknown, marked.key, List(marked.der))
      d <- x5.OCSP.verifyStapled(declined, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(d == Right(x5.OCSP.Status.Unknown), s"a delegated responder that declines is believed, got $d")
      // RFC 5280 section 6.1.4: a certificate marking an extension kufuli cannot process is not one
      // to proceed past, and a responder is a certificate like any other.
      opaque <- x509fixtures.issuedBy(
                  s.issued,
                  22,
                  "responder.example",
                  List(x509fixtures.endEntity, x509fixtures.eku(ocspSigning), x509fixtures.ext(Array[Byte](0x55, 0x1d, 0x24), true, seq()))
                )
      unreadable <- response(s.certId, statusGood, opaque.key, List(opaque.der))
      u <- x5.OCSP.verifyStapled(unreadable, s.leaf, s.ca, ocspAt).either.absolve
      _ <- check(u == Left(x5.PathInvalid.BadSignature), s"a responder with an unreadable critical extension is not a signer, got $u")
    yield ()
    end for
  }

  test("X25519 small-order points are refused at the raw door, non-canonical and through an SPKI, and trailing bytes are Malformed") {
    // The seven low-order Curve25519 points (RFC 7748 section 6.1).
    val blocklist = List(
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0100000000000000000000000000000000000000000000000000000000000000",
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    )
    for h <- blocklist do assertEquals(PublicKey.parse(X25519)(Raw(hex(h))).map(_ => ()), Left(InvalidKey.WeakPoint), h)
    val order8 = unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    // Non-canonical: byte 31's top bit set, masked away (RFC 7748 5).
    assertEquals(PublicKey.parse(X25519)(Raw(Slice.of(order8.updated(31, 0x80.toByte)))).map(_ => ()), Left(InvalidKey.WeakPoint))
    val xSpki = unhex("302a300506032b656e032100") ++ order8
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(xSpki))).map(_ => ()), Left(InvalidKey.WeakPoint))
    assertEquals(PublicKey.parse(X25519)(SPKI(Slice.of(xSpki))).map(_ => ()), Left(InvalidKey.WeakPoint))
    val evil = xSpki ++ Array.fill[Byte](32)(0x11)
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(evil))).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(X25519)(SPKI(Slice.of(evil))).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("an import is bound to the family and curve the caller named, not to what the encoding says") {
    val ed = Ed25519.generate()
    assertEquals(PublicKey.parse(X25519)(ed.publicKey.spki).map(_ => ()), Left(InvalidKey.Malformed))
    val p256 = P256.generate()
    assertEquals(PublicKey.parse(P384)(p256.publicKey.spki).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(PrivateKey.parse(P384)(got(p256.privateKey.pkcs8)).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a stored public key exports its 32-byte point, and an SPKI spelling a length in long form is refused") {
    val point = Array.tabulate[Byte](32)(i => (i + 3).toByte)
    val canonical = Array[Byte](0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00) ++ point
    val k = got(PublicKey.parse(Ed25519)(SPKI(Slice.of(canonical))))
    assertEquals(k.raw.toSlice.toArray.toList, point.toList)
    val longForm = Array[Byte](0x30, 0x81.toByte, 0x2a) ++ canonical.drop(2)
    assertEquals(PublicKey.parse(Ed25519)(SPKI(Slice.of(longForm))).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a back end refuses an encoding without naming an arm, and the door names it from the form it was handed") {
    assertEquals(summon[Keys[Ed25519]].publicOf(Slice.of(Array[Byte](1, 2, 3))).map(_ => ()), Left(Refused))
    assertEquals(PublicKey.parse(Ed25519)(SPKI(Slice.of(Array[Byte](1, 2, 3)))).map(_ => ()), Left(InvalidKey.Malformed))
    assertEquals(PrivateKey.parse(Ed25519)(PKCS8(Slice.of(Array[Byte](1, 2, 3)))).map(_ => ()), Left(InvalidKey.Malformed))
    val offCurve =
      seq(seq(x509fixtures.oid(ecPublicKey), x509fixtures.oid(prime256v1)), tlv(0x03, Array[Byte](0, 4) ++ Array.fill[Byte](64)(0xff.toByte)))
    assertEquals(PublicKey.parse(P256)(SPKI(Slice.of(offCurve))).map(_ => ()), Left(InvalidKey.NotOnCurve))
  }

  test("an SPKI door holds the family's raw form: a 33-octet Ed25519 key is WrongLength, and RSA's floor precedes the back end") {
    def bits(point: Array[Byte]) = tlv(0x03, Array[Byte](0) ++ point)
    val edOversize = seq(seq(x509fixtures.oid(x509fixtures.edOid)), bits(new Array[Byte](33)))
    assertEquals(PublicKey.parse(Ed25519)(SPKI(Slice.of(edOversize))).map(_ => ()), Left(InvalidKey.WrongLength(32, 33)))
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(edOversize))).map(_ => ()), Left(InvalidKey.WrongLength(32, 33)))
    // A sub-floor modulus with an exponent a back end would also refuse: the floor answers first.
    val weakRsa = seq(
      seq(x509fixtures.oid(rsaEncryption), Array[Byte](0x05, 0x00)),
      bits(seq(tlv(0x02, Array[Byte](0) ++ Array.fill[Byte](128)(0xff.toByte)), tlv(0x02, Array[Byte](0))))
    )
    assertEquals(PublicKey.parse(RSA)(SPKI(Slice.of(weakRsa))).map(_ => ()), Left(InvalidKey.Unsupported))
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(weakRsa))).map(_ => ()), Left(InvalidKey.Unsupported))
    // The inner RSAPublicKey spells a small length in long form: one value, two spellings.
    val innerContent = tlv(0x02, Array[Byte](0) ++ Array.fill[Byte](8)(1.toByte)) ++ tlv(0x02, Array[Byte](3))
    val longFormInner = Array[Byte](0x30, 0x81.toByte, innerContent.length.toByte) ++ innerContent
    val nonStrict = seq(seq(x509fixtures.oid(rsaEncryption), Array[Byte](0x05, 0x00)), bits(longFormInner))
    assertEquals(PublicKey.parse(RSA)(SPKI(Slice.of(nonStrict))).map(_ => ()), Left(InvalidKey.Malformed))
  }

  test("a certificate yields its subject key through the import door") {
    assert(anyCert.publicKey.isRight)
  }

  test("JWT with deeply nested JSON is rejected (Malformed), not a stack overflow") {
    val depth = 200
    val payload = "[" * depth + "]" * depth
    val header = """{"alg":"ES256","kid":"k"}"""
    val token =
      Base64Url.encode(header.getBytes("UTF-8").nn) + "." + Base64Url.encode(payload.getBytes("UTF-8").nn) + "." + Base64Url.encode(
        "sig".getBytes.nn
      )
    assertEquals(JWT.peek(token), Left(JWT.Malformed))
  }
end HardeningSuite
