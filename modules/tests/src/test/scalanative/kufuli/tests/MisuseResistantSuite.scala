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

import com.github.plokhotnyuk.jsoniter_scala.core.*

import kufuli.*
import kufuli.tests.support.*
import kufuli.tests.wycheproof.*

/** XChaCha20-Poly1305 and AES-256-GCM-SIV, which aws-lc alone serves, against Wycheproof both ways:
  * encryption to the published ciphertext, and decryption to the published plaintext or a refusal.
  */
class MisuseResistantSuite extends munit.FunSuite:

  private def vectors[A <: AeadAlgorithm](json: String, spec: AeadSpec[A])(using AEAD[A]): Unit =
    val cases =
      for
        g <- readFromString[Js](json).field("testGroups").arr.toList
        if g.field("keySize").int == spec.keyLength * 8 && g.field("ivSize").int == spec.nonceLength * 8 && g
          .field("tagSize")
          .int == spec.tagLength * 8
        t <- g.field("tests").arr.toList
        res = t.field("result").str
        if res == "valid" || res == "invalid"
      yield t
    assert(cases.nonEmpty, "the corpus at this key and nonce size is empty")
    val mismatches = cases.flatMap { t =>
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
    }
    assert(mismatches.isEmpty, s"${mismatches.size} mismatches: ${mismatches.take(6).mkString("; ")}")
  end vectors

  test("XChaCha20-Poly1305 seals to and opens Wycheproof's vectors") {
    vectors(Xchacha20Poly1305TestJson.json, XChaCha20Poly1305)
  }

  test("AES-256-GCM-SIV seals to and opens Wycheproof's vectors") {
    vectors(AesGcmSivTestJson.json, AES256GCMSIV)
  }
end MisuseResistantSuite
