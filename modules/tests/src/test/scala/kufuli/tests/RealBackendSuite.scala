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

import scala.concurrent.duration.*

import boilerplate.Slice
import boilerplate.codec
import cats.effect.IO

import kufuli.*
import kufuli.jose.*
import kufuli.tests.support.*
import kufuli.x509 as x5

class RealBackendSuite extends munit.CatsEffectSuite:

  private val now = 1_700_000_000L

  private val caPem =
    """-----BEGIN CERTIFICATE-----
MIIBkzCCATmgAwIBAgIUfBid6gGHCJh1s5LsbQsDwQrulv0wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI2MDcxMjAxMzUwOVoXDTM2MDcw
OTAxMzUwOVowFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAE6IPTCA5KGi40r1Kj3txg9G7mlEuIVA+h7P3h/j+iG0oHs3Co
uTPzSXs7eiHzd3b6m42+My8SQAWABQiXTHzzU6NjMGEwHQYDVR0OBBYEFHbVnKgI
ae/yr3ZL82d1voI8lNsEMB8GA1UdIwQYMBaAFHbVnKgIae/yr3ZL82d1voI8lNsE
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gA
MEUCIEnpuq4bw9fVKuLP7zblcT+5wECACp3ldG+lLjMbM/imAiEA8rG96I+Xrhmz
nDMs9Kp6zwtMzwY2stmLBVOUBGMX780=
-----END CERTIFICATE-----"""
  private val leafPem =
    """-----BEGIN CERTIFICATE-----
MIIBujCCAWCgAwIBAgIUW8M3daaQqFDOkL9e7B85QC5V+S0wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI2MDcxMjAxMzUwOVoXDTI3MDcx
MjAxMzUwOVowFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAASEnWnWJ6znfIICnRQ37RPxS2YRhFjtoBd7vAUf5jCuzFhUum+8
H/721UlR26OHZkVmfZNR70Kw8HrOLiH+41kho4GKMIGHMCUGA1UdEQQeMByCC2V4
YW1wbGUuY29tgg0qLmV4YW1wbGUuY29tMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAkG
A1UdEwQCMAAwHQYDVR0OBBYEFEmAL/JRZ7O+FuojUPBRooLIa87ZMB8GA1UdIwQY
MBaAFHbVnKgIae/yr3ZL82d1voI8lNsEMAoGCCqGSM49BAMCA0gAMEUCIQDFqwzq
1M2HntlgsdhkSt4QmWl3OLBm5JjgzW9uDnwuEgIgZXHTFDhWHEjRyNyONxTTmKm4
Pv/5JMnVs9fgK3Whg6g=
-----END CERTIFICATE-----"""

  test("AEAD: AES-256-GCM and ChaCha20-Poly1305 boxes open under their identity and are refused under another") {
    val g = AES256GCM.generate()
    val gbox = g.seal(bytes("gcm"), bytes("aad"))
    assertEquals(g.open(gbox, bytes("aad")).map(same(_, bytes("gcm"))), Right(true))
    assertEquals(g.open(gbox, bytes("x")), Left(AuthFailed))
    val c = ChaCha20Poly1305.generate()
    val cbox = c.seal(bytes("chacha"), bytes(""))
    assertEquals(c.open(cbox, bytes("")).map(same(_, bytes("chacha"))), Right(true))
  }

  test("an incremental hasher's snapshot, taken twice, gives the same digest: it consumes nothing") {
    val h = SHA256.hasher()
    h.update(bytes("client"))
    val one = h.digest
    h.update(bytes("hello"))
    assertEquals(one, SHA256.digest(bytes("client")))
    assertEquals(h.digest, SHA256.digest(bytes("clienthello")))
    assertEquals(h.digest, h.digest)
    h.close()
  }

  test("prepared RSA handles sign and verify what the one-shot ops do") {
    val rsa = RSA.generate(RSA.bits(2048))
    val sig = rsa.privateKey.signer(Scheme.RSAPSS(SHA256)).sign(bytes("m"))
    assertEquals(rsa.publicKey.verifier(Scheme.RSAPSS(SHA256)).verify(bytes("m"), sig), Right(()))
    assertEquals(rsa.publicKey.verify(bytes("m"), sig, Scheme.RSAPSS(SHA256)), Right(()))
  }

  test("key wrap: AES-KW and AES-KWP wrap a key that unwraps to one opening the original's box") {
    val target = AES256GCM.generate()
    val box = target.seal(bytes("v"), bytes(""))
    val kw = AES256KW.generate()
    assertEquals(kw.unwrap(got(kw.wrap(target)).toSlice, AES256GCM).flatMap(_.open(box, bytes(""))).map(same(_, bytes("v"))), Right(true))
    val kwp = AES256KWP.generate()
    assertEquals(kwp.unwrap(got(kwp.wrap(target)).toSlice, AES256GCM).flatMap(_.open(box, bytes(""))).map(same(_, bytes("v"))), Right(true))
  }

  test("jose: ES256/EdDSA/HS256 sign+verify; expiry/audience/allowlist rejections; JWK; peek") {
    val p = P256.generate()
    val jwks = JwkSet(JWK.of("k1", p.publicKey))
    val claims = JWT.Claims.empty
      .subject("alice")
      .issuer("iss")
      .audience("api")
      .expiresIn(1.hour)
      .id("jti")
      .claim("htm", JoseValue.Str("POST"))
    val policy = JWT.Policy("api", ES256, EdDSA).issuer("iss").skew(60)
    val ed = Ed25519.generate()
    val mk = HMAC(SHA256).generate()
    for
      tok <- JWT.sign(claims, ES256, "k1", now)(p.privateKey).absolve
      v <- JWT.verify(tok.compact, jwks, policy, now).either.absolve
      _ <- check(v.exists(_.subject.contains("alice")), "es256 verify + sub")
      _ <- check(v.exists(_.claims.get("htm").contains(JoseValue.Str("POST"))), "custom claim round-trip")
      exp <- JWT.verify(tok.compact, jwks, policy, now + 7200).either.absolve
      _ <- check(exp.isLeft, "expired rejected")
      aud <- JWT.verify(tok.compact, jwks, JWT.Policy("other", ES256), now).either.absolve
      _ <- check(aud.isLeft, "audience mismatch rejected")
      alg <- JWT.verify(tok.compact, jwks, JWT.Policy("api", EdDSA), now).either.absolve
      _ <- check(alg.isLeft, "algorithm not allowlisted rejected")
      _ <-
        check(JWT.peek(tok.compact).exists(u => u.issuer.contains("iss") && u.kid.contains("k1") && u.algorithm == "ES256"), "peek routing")
      edTok <- JWT.sign(JWT.Claims.empty.audience("api").expiresIn(1.hour), EdDSA, "e1", now)(ed.privateKey).absolve
      edOk <- JWT.verify(edTok.compact, JwkSet(JWK.of("e1", ed.publicKey)), JWT.Policy("api", EdDSA), now).either.absolve
      _ <- check(edOk.isRight, "eddsa verify")
      hsTok <- JWT.sign(JWT.Claims.empty.audience("api").expiresIn(1.hour), HS256, now)(mk).either.absolve
      hsOk <- IO.fromEither(hsTok.left.map(e => AssertionError(e.toString)))
                .flatMap(t => JWT.verify(t.compact, HS256, mk, JWT.Policy("api", HS256), now).either.absolve)
      _ <- check(hsOk.isRight, "hs256 verify")
    yield ()
    end for
  }

  test("an RSA key read from the n and e its JWK carries has the original's SPKI") {
    val key = RSA.generate(RSA.bits(2048)).publicKey
    val json = JWK.of("r", key).json
    def member(name: String) =
      got(codec.Base64Url.decode(s""""$name":"([^"]+)"""".r.findFirstMatchIn(json).flatMap(m => Option(m.group(1))).getOrElse("")))
    assertEquals(PublicKey.of(RSA)(RSA.Components(Slice.of(member("n")), Slice.of(member("e")))).map(_.spki), Right(key.spki))
  }

  // Nested custom claims must survive sign -> verify verbatim: DPoP binds `cnf.jkt` and OIDC
  // back-channel logout carries a nested `events` object.
  test("jose: nested + array custom claims round-trip through sign/verify (jsoniter)") {
    val cnf = JoseValue.Obj(Map("jkt" -> JoseValue.Str("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")))
    val events = JoseValue.Obj(Map("http://schemas.openid.net/event/backchannel-logout" -> JoseValue.Obj(Map.empty)))
    val claims = JWT.Claims.empty
      .subject("u")
      .audience("api")
      .expiresIn(1.hour)
      .claim("cnf", cnf)
      .claim("events", events)
      .claim("scope", JoseValue.Arr(List(JoseValue.Str("read"), JoseValue.Str("write"))))
      .claim("n", JoseValue.Num(42))
      .claim("b", JoseValue.Bool(true))
      .claim("z", JoseValue.Null)
    val ed = Ed25519.generate()
    for
      tok <- JWT.sign(claims, EdDSA, "k", now)(ed.privateKey).absolve
      v <- JWT.verify(tok.compact, JwkSet(JWK.of("k", ed.publicKey)), JWT.Policy("api", EdDSA), now).either.absolve
      claimed = v.toOption.map(_.claims)
      _ <- check(claimed.flatMap(_.get("cnf")).contains(cnf), "nested cnf object round-trips")
      _ <- check(claimed.flatMap(_.get("events")).contains(events), "nested empty-object events round-trips")
      _ <- check(claimed.flatMap(_.get("scope")).contains(JoseValue.Arr(List(JoseValue.Str("read"), JoseValue.Str("write")))), "array claim")
      _ <- check(claimed.flatMap(_.get("n")).contains(JoseValue.Num(42)), "number claim")
      _ <- check(claimed.flatMap(_.get("b")).contains(JoseValue.Bool(true)), "bool claim")
      _ <- check(claimed.flatMap(_.get("z")).contains(JoseValue.Null), "null claim")
    yield ()
    end for
  }

  test("x509: real EC chain path validation, SAN/wildcard, EKU-by-purpose, negatives") {
    val leaf = x5.Certificate.parse(leafPem).toOption.get
    val ca = x5.Certificate.parse(caPem).toOption.get
    val anchors = x5.TrustAnchors(ca)
    val at = 1_800_000_000L
    val host = x5.ServerId.parse("example.com").toOption.get
    val wild = x5.ServerId.parse("foo.example.com").toOption.get
    val evil = x5.ServerId.parse("evil.com").toOption.get
    for
      _ <- check(leaf.subjectAltDns.sorted == List("*.example.com", "example.com"), "SAN parsed")
      ok <- x5.CertPath.verify(List(leaf), anchors, at, host).either.absolve
      _ <- check(ok.isRight, "serverauth valid")
      w <- x5.CertPath.verify(List(leaf), anchors, at, wild).either.absolve
      _ <- check(w.isRight, "wildcard SAN valid")
      nm <- x5.CertPath.verify(List(leaf), anchors, at, evil).either.absolve
      _ <- check(nm == Left(x5.PathInvalid.NameMismatch), "wrong host -> NameMismatch")
      ex <- x5.CertPath.verify(List(leaf), anchors, 1_600_000_000L, host).either.absolve
      _ <- check(ex == Left(x5.PathInvalid.Expired), "expired -> Expired")
      cu <- x5.CertPath.verifyClient(List(leaf), anchors, at).either.absolve
      _ <- check(cu == Left(x5.PathInvalid.ConstraintViolated), "clientauth on serverauth leaf -> ConstraintViolated")
      _ <- check(x5.Certificate.chain(leafPem + "\n" + caPem).map(_.length) == Right(2), "chainFromPem")
    yield ()
    end for
  }
  test("an RSA-8192 key stores, signs and verifies: no back end caps the encoded length") {
    // Its PrivateKeyInfo is 4679 octets, past a common-case staging buffer a back end could marshal into.
    val pkcs8 = got(codec.Base64.decode(BigRsa.pkcs8Base64))
    val spki = got(codec.Base64.decode(BigRsa.spkiBase64))
    val priv = got(PrivateKey.parse(RSA)(PKCS8(Slice.of(pkcs8))))
    val pub = got(PublicKey.parse(RSA)(SPKI(Slice.of(spki))))
    val sig = priv.sign(bytes("record"), Scheme.RSAPSS(SHA256))
    assertEquals(pub.verify(bytes("record"), sig, Scheme.RSAPSS(SHA256)), Right(()))
    assert(got(priv.pkcs8).use(_.length) > 4096)
  }
end RealBackendSuite
