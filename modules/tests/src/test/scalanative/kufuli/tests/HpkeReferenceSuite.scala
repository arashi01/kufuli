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

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import kufuli.*
import kufuli.tests.support.*

@extern
private object hpkeC:
  def kufuli_tests_hpke_open(
    aead: CInt,
    sk: Ptr[Byte],
    skLen: CSize,
    enc: Ptr[Byte],
    encLen: CSize,
    info: Ptr[Byte],
    infoLen: CSize,
    ad: Ptr[Byte],
    adLen: CSize,
    ct: Ptr[Byte],
    ctLen: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    max: CSize
  ): CInt = extern
end hpkeC

/** aws-lc's own EVP_HPKE opens what kufuli's composition seals, in every suite kufuli offers. */
class HpkeReferenceSuite extends munit.FunSuite:

  private def opened(id: Int, seed: Array[Byte], box: HPKE.Sealed, info: Array[Byte], aad: Array[Byte]): Option[Array[Byte]] =
    val enc = box.enc.toSlice.toArray
    val ct = box.ciphertext.toSlice.toArray
    val out = new Array[Byte](ct.length)
    val n = stackalloc[CSize]()
    val ok = hpkeC.kufuli_tests_hpke_open(
      id,
      seed.at(0),
      seed.length.toCSize,
      enc.at(0),
      enc.length.toCSize,
      info.at(0),
      info.length.toCSize,
      aad.at(0),
      aad.length.toCSize,
      ct.at(0),
      ct.length.toCSize,
      out.at(0),
      n,
      out.length.toCSize
    )
    Option.when(ok == 1)(out.take((!n).toInt))
  end opened

  test("EVP_HPKE opens kufuli's seal under AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, and refuses another info") {
    val seed = Array.tabulate[Byte](32)(i => (i * 3 + 1).toByte)
    val reader = got(PrivateKey.of(X25519)(boilerplate.Slice.of(seed))).publicKey()
    val info = "kufuli reference".getBytes("UTF-8").nn
    val aad = "aad".getBytes("UTF-8").nn
    val message = "for one reader".getBytes("UTF-8").nn
    def check[A <: AeadAlgorithm](id: Int, suite: HPKE.Suite[X25519, A])(using AEAD[A]): Unit =
      val box = HPKE.seal(suite, reader, boilerplate.Slice.of(info), boilerplate.Slice.of(aad), boilerplate.Slice.of(message))
      assert(opened(id, seed, box, info, aad).exists(_.sameElements(message)), s"suite $id")
      assert(opened(id, seed, box, "other".getBytes("UTF-8").nn, aad).isEmpty, s"suite $id under another info")
    check(1, HPKE.Suite.X25519AES128GCM)
    check(2, HPKE.Suite.X25519AES256GCM)
    check(3, HPKE.Suite.X25519ChaCha20Poly1305)
  }
end HpkeReferenceSuite
