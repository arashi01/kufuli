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

import scala.annotation.tailrec

import boilerplate.Slice
import com.github.plokhotnyuk.jsoniter_scala.core.*

import kufuli.*
import kufuli.tests.support.*
import kufuli.tests.wycheproof.*

/** Wycheproof's corpora run through kufuli's doors, shared by the suites of every row. */
private[tests] object WycheproofRuns:
  def hb(s: String): Array[Byte] =
    if s.isEmpty then Array.emptyByteArray else s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  def hx(b: Array[Byte]): String = b.map(x => f"${x & 0xff}%02x").mkString

  def parse(json: String): Js = readFromString[Js](json)

  def report(rs: List[String], what: String): Unit =
    assert(rs.isEmpty, s"$what: ${rs.size} mismatches: ${rs.take(6).mkString("; ")}")

  def runVerify(json: String, key: Js => String, verify: (String, String, String) => Boolean): Int = runVerify(json, key, verify, _ => true)

  /** Every valid or invalid case `admit` takes: a valid signature verifies under the group's key,
    * and an invalid one is refused, at a door or by `verify`, as the corpus expects.
    */
  def runVerify(json: String, key: Js => String, verify: (String, String, String) => Boolean, admit: Js => Boolean): Int =
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        material = key(g)
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if (res == "valid" || res == "invalid") && admit(t)
      yield (material, t.field("msg").str, t.field("sig").str, res, t.field("tcId").int)
    assert(cases.nonEmpty, "wycheproof verify corpus is empty")
    report(
      cases.flatMap((material, msg, sig, res, tc) =>
        val accepted = verify(material, msg, sig)
        Option.when(accepted != (res == "valid"))(s"tc$tc expected=$res accepted=$accepted")
      ),
      "verify"
    )
    cases.size
  end runVerify

  /** Each case at the spec's key, nonce and tag sizes, both ways: a valid one opens to its
    * plaintext and seals to its ciphertext, and an invalid one does not open.
    */
  def sealsAndOpens[A <: AeadAlgorithm](json: String, spec: AeadSpec[A])(using AEAD[A]): Unit =
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        if g.field("keySize").int == spec.keyLength * 8 && g.field("ivSize").int == spec.nonceLength * 8 && g
          .field("tagSize")
          .int == spec.tagLength * 8
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if res == "valid" || res == "invalid"
      yield t
    assert(cases.nonEmpty, "the corpus at this key and nonce size is empty")
    report(
      cases.flatMap { t =>
        val key = got(SecretKey.of(spec)(hex(t.field("key").str)))
        val nonce = got(Nonce.parse(spec)(hex(t.field("iv").str)))
        val aad = hex(t.field("aad").str)
        val expected = t.field("ct").str + t.field("tag").str
        val opened = key.decrypt(nonce, aad, hex(expected)).map(hexOf(_))
        val tc = t.field("tcId").int
        if t.field("result").str == "valid" then
          List(
            Option.when(opened != Right(t.field("msg").str))(s"tc$tc did not open to the published plaintext"),
            Option.when(hexOf(key.encrypt(nonce, aad, hex(t.field("msg").str)).toSlice) != expected)(
              s"tc$tc did not seal to the published ciphertext"
            )
          ).flatten
        else Option.when(opened.isRight)(s"tc$tc opened a vector the corpus marks invalid").toList
      },
      "aead"
    )
  end sealsAndOpens
end WycheproofRuns

class WycheproofSuite extends munit.FunSuite:
  import WycheproofRuns.*

  // FIPS 203 KeyGen and Decaps against the published (seed, ek, c, K) quadruples. Every `invalid` case
  // in this corpus is a seed or ciphertext length violation, which kufuli refuses at its typed doors.
  private def runMlKem[K <: KemAlgorithm](json: String, spec: KemSpec[K])(using Keys[K], RawKeys[K], KEM[K], KeyType.Seeded[K]): Unit =
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        t <- g.field("tests").arr.toList
      yield t
    assert(cases.nonEmpty, s"ML-KEM corpus for ${spec.publicKeyLength}-byte keys is empty")
    report(
      cases.flatMap { t =>
        val tc = t.field("tcId").int
        val key = PrivateKey.of(spec)(Slice.of(hb(t.field("seed").str)))
        val ct = KemCiphertext.parse(spec)(Slice.of(hb(t.field("c").str)))
        if t.field("result").str != "valid" then Option.unless(key.isLeft || ct.isLeft)(s"tc$tc accepted a length-invalid vector")
        else
          val priv = got(key)
          val ek = got(PublicKey.parse(spec)(Raw(Slice.of(hb(t.field("ek").str)))))
          val secret = priv.decapsulate(got(ct)).use(s => hx(s.toArray))
          Option
            .when(hx(ek.raw.toSlice.toArray) != t.field("ek").str)(s"tc$tc ek mismatch")
            .orElse(Option.when(secret != t.field("K").str)(s"tc$tc shared secret mismatch"))
      },
      "ml-kem"
    )
  end runMlKem

  private def openAead[A <: AeadAlgorithm](spec: AeadSpec[A], k: Array[Byte], iv: Array[Byte], aad: Array[Byte], ctTag: Array[Byte])(using
    AEAD[A]
  ): Option[Array[Byte]] =
    for
      key <- SecretKey.of(spec)(Slice.of(k)).toOption
      nonce <- Nonce.parse(spec)(Slice.of(iv)).toOption
      plain <- key.decrypt(nonce, Slice.of(aad), Slice.of(ctTag)).toOption
    yield plain.toArray

  // Restricted to the 96-bit-nonce and 128-bit-tag groups at the key sizes kufuli serves.
  private def runAead(json: String, open: (Int, Array[Byte], Array[Byte], Array[Byte], Array[Byte]) => Option[Array[Byte]]): Unit =
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        if g.field("ivSize").int == 96 && g.field("tagSize").int == 128 && g.field("keySize").int != 192
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if res == "valid" || res == "invalid"
      yield (g.field("keySize").int, t)
    assert(cases.nonEmpty, "wycheproof aead corpus is empty")
    report(
      cases.flatMap { (keySize, t) =>
        val opened = open(keySize,
                          hb(t.field("key").str),
                          hb(t.field("iv").str),
                          hb(t.field("aad").str),
                          hb(t.field("ct").str) ++ hb(t.field("tag").str)
        )
        val pass = if t.field("result").str == "valid" then opened.exists(_.sameElements(hb(t.field("msg").str))) else opened.isEmpty
        Option.when(!pass)(s"tc${t.field("tcId").int} expected=${t.field("result").str}")
      },
      "aead"
    )
  end runAead

  // A valid case whose payload is an AES-128 or AES-256 key unwraps to a key that wraps back to the published
  // ciphertext; every invalid ciphertext is refused as AuthFailed, whichever key it is unwrapped as.
  private def runWrap[W <: WrapAlgorithm](json: String, spec: WrapSpec[W])(using Wrap[W]): Int =
    given WrapSpec[W] = spec
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        if g.field("keySize").int == spec.keyLength * 8
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if res == "invalid" || (res == "valid" && Set(16, 32).contains(t.field("msg").str.length / 2))
      yield t
    assert(cases.nonEmpty, s"wycheproof wrap corpus has no case for $spec")
    report(
      cases.flatMap { t =>
        val kek = got(SecretKey.of(spec)(hex(t.field("key").str)))
        val ct = t.field("ct").str
        val tc = t.field("tcId").int
        if t.field("result").str == "valid" then
          val rewrapped =
            if t.field("msg").str.length == 32 then kek.unwrap(hex(ct), AES128GCM).flatMap(k => kek.wrap(k))
            else kek.unwrap(hex(ct), AES256GCM).flatMap(k => kek.wrap(k))
          Option.when(rewrapped.map(b => hexOf(b.toSlice)) != Right(ct))(s"tc$tc did not unwrap and wrap back to the published ciphertext")
        else
          val as128 = kek.unwrap(hex(ct), AES128GCM).map(_ => ())
          val as256 = kek.unwrap(hex(ct), AES256GCM).map(_ => ())
          Option.when(as128 != Left(AuthFailed) || as256 != Left(AuthFailed))(s"tc$tc was not refused as AuthFailed: $as128, $as256")
      },
      "wrap"
    )
    cases.size
  end runWrap

  private def ecdsaP1363[C <: Curve](json: String, curve: CurveSpec[C])(using Keys[C], Signing[C]): Int =
    given CurveSpec[C] = curve
    runVerify(
      json,
      g => g.field("publicKeyDer").str,
      (spki, msg, sig) =>
        (for
          k <- PublicKey.parse(curve)(SPKI(Slice.of(hb(spki)))).toOption
          s <- Signature.parse(curve)(Slice.of(hb(sig))).toOption
        yield k.verify(Slice.of(hb(msg)), s).isRight).getOrElse(false)
    )

  // kufuli signs and verifies under ML-DSA's empty context (FIPS 204 5.2), so the cases that carry a context are
  // outside what it can express.
  private def mlDsa[M <: SignatureAlgorithm](json: String, spec: MLDSASpec[M])(using RawKeys[M], Signing[M], Scheme.Default[M]): Int =
    runVerify(
      json,
      g => g.field("publicKey").str,
      (pk, msg, sig) =>
        (for
          k <- PublicKey.parse(spec)(Raw(Slice.of(hb(pk)))).toOption
          s <- Signature.parse(spec)(Slice.of(hb(sig))).toOption
        yield k.verify(Slice.of(hb(msg)), s).isRight).getOrElse(false),
      t => t.field("ctx").str.isEmpty
    )

  test("Wycheproof AES-GCM: decrypt/verify (auth-bypass) corpus, 96-bit nonce") {
    runAead(
      AesGcmTestJson.json,
      (keySize, k, iv, aad, ctTag) =>
        if keySize == 128 then openAead(AES128GCM, k, iv, aad, ctTag) else openAead(AES256GCM, k, iv, aad, ctTag)
    )
  }

  test("Wycheproof ChaCha20-Poly1305: decrypt/verify (auth-bypass) corpus") {
    runAead(Chacha20Poly1305TestJson.json, (_, k, iv, aad, ctTag) => openAead(ChaCha20Poly1305, k, iv, aad, ctTag))
  }

  test("Wycheproof AES-KW and AES-KWP: a key unwraps and wraps back to the corpus, and every invalid ciphertext is AuthFailed") {
    assertEquals(runWrap(AesWrapTestJson.json, AES128KW), 37)
    assertEquals(runWrap(AesWrapTestJson.json, AES256KW), 62)
    assertEquals(runWrap(AesKwpTestJson.json, AES128KWP), 56)
    assertEquals(runWrap(AesKwpTestJson.json, AES256KWP), 75)
  }

  // The group's SPKI is the key's form at the door; an invalid case whose key or signature a door
  // refuses is a rejection, as the corpus expects.
  test("Wycheproof ECDSA P-256, P-384 and P-521 in P1363 form (raw r||s): verify corpora") {
    assert(ecdsaP1363(EcdsaSecp256r1Sha256P1363TestJson.json, P256) > 100)
    assert(ecdsaP1363(EcdsaSecp384r1Sha384P1363TestJson.json, P384) > 100)
    assert(ecdsaP1363(EcdsaSecp521r1Sha512P1363TestJson.json, P521) > 100)
  }

  test("Wycheproof ML-DSA-44, ML-DSA-65 and ML-DSA-87: verify corpora under the empty context") {
    assert(mlDsa(Mldsa44VerifyTestJson.json, MLDSA44) > 100)
    assert(mlDsa(Mldsa65VerifyTestJson.json, MLDSA65) > 100)
    assert(mlDsa(Mldsa87VerifyTestJson.json, MLDSA87) > 100)
  }

  test("Wycheproof ML-KEM-768/1024: FIPS 203 KeyGen and Decaps over the published seeds") {
    runMlKem(Mlkem768TestJson.json, MLKEM768)
    runMlKem(Mlkem1024TestJson.json, MLKEM1024)
  }

  test("Wycheproof Ed25519: verify corpus") {
    runVerify(
      Ed25519TestJson.json,
      g => g.field("publicKey").field("pk").str,
      (pk, msg, sig) =>
        (for
          k <- PublicKey.parse(Ed25519)(Raw(Slice.of(hb(pk)))).toOption
          s <- Signature.parse(Ed25519)(Slice.of(hb(sig))).toOption
        yield k.verify(Slice.of(hb(msg)), s).isRight).getOrElse(false)
    )
  }
end WycheproofSuite

// Hand-written over jsoniter-scala-core (no macros, so it links on Native); decode-only.
private enum Js:
  case S(v: String)
  case N(v: Double)
  case B(v: Boolean)
  case Nul
  case A(v: Vector[Js])
  case O(v: Map[String, Js])

private object Js:
  given codec: JsonValueCodec[Js] = new JsonValueCodec[Js]:
    def nullValue: Js = Js.Nul
    def encodeValue(x: Js, out: JsonWriter): Unit = sys.error("Wycheproof Js is decode-only")
    def decodeValue(in: JsonReader, default: Js): Js =
      if in.isNextToken('n') then in.readNullOrError(Js.Nul, "expected value")
      else
        in.rollbackToken()
        in.nextToken() match
          case '"'       => in.rollbackToken(); Js.S(in.readString(""))
          case 't' | 'f' => in.rollbackToken(); Js.B(in.readBoolean())
          case '['       =>
            val elems = Vector.newBuilder[Js]
            if !in.isNextToken(']') then
              in.rollbackToken()
              @tailrec def loop(): Unit =
                val _ = elems += decodeValue(in, default)
                if in.isNextToken(',') then loop()
              loop()
              if !in.isCurrentToken(']') then in.arrayEndOrCommaError()
            Js.A(elems.result())
          case '{' =>
            val fields = Map.newBuilder[String, Js]
            if !in.isNextToken('}') then
              in.rollbackToken()
              @tailrec def loop(): Unit =
                val k = in.readKeyAsString()
                val _ = fields += (k -> decodeValue(in, default))
                if in.isNextToken(',') then loop()
              loop()
              if !in.isCurrentToken('}') then in.objectEndOrCommaError()
            Js.O(fields.result())
          case _ => in.rollbackToken(); Js.N(in.readDouble())
        end match

  extension (j: Js)
    def field(k: String): Js = j match
      case Js.O(m) => m.getOrElse(k, Js.Nul)
      case _       => Js.Nul
    def arr: Vector[Js] = j match
      case Js.A(v) => v
      case _       => Vector.empty
    def str: String = j match
      case Js.S(s) => s
      case _       => ""
    def int: Int = j match
      case Js.N(n) => n.toInt
      case _       => 0
  end extension
end Js
