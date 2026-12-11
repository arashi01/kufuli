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

class WycheproofSuite extends munit.FunSuite:

  private def hb(s: String): Array[Byte] =
    if s.isEmpty then Array.emptyByteArray else s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  private def hx(b: Array[Byte]): String = b.map(x => f"${x & 0xff}%02x").mkString

  private def parse(json: String): Js = readFromString[Js](json)

  private def report(rs: List[String], what: String): Unit =
    assert(rs.isEmpty, s"$what: ${rs.size} mismatches: ${rs.take(6).mkString("; ")}")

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

  private def runVerify(json: String, key: Js => String, verify: (String, String, String) => Boolean): Unit =
    val cases =
      for
        g <- parse(json).field("testGroups").arr.toList
        material = key(g)
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if res == "valid" || res == "invalid"
      yield (material, t.field("msg").str, t.field("sig").str, res, t.field("tcId").int)
    assert(cases.nonEmpty, "wycheproof verify corpus is empty")
    report(
      cases.flatMap((material, msg, sig, res, tc) =>
        val accepted = verify(material, msg, sig)
        Option.when(accepted != (res == "valid"))(s"tc$tc expected=$res accepted=$accepted")
      ),
      "verify"
    )
  end runVerify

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

  // The group's SPKI is the key's form at the door; an invalid case whose key or signature a door
  // refuses is a rejection, as the corpus expects.
  test("Wycheproof ECDSA secp256r1 p1363 (raw r||s): verify corpus") {
    runVerify(
      EcdsaSecp256r1Sha256P1363TestJson.json,
      g => g.field("publicKeyDer").str,
      (spki, msg, sig) =>
        (for
          k <- PublicKey.parse(P256)(SPKI(Slice.of(hb(spki)))).toOption
          s <- Signature.parse(P256)(Slice.of(hb(sig))).toOption
        yield k.verify(Slice.of(hb(msg)), s).isRight).getOrElse(false)
    )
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
