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

import scala.compiletime.testing.Error
import scala.compiletime.testing.typeCheckErrors

/** One negative per capability Node lacks. */
class NodeSuite extends munit.FunSuite:

  private def refused(errors: List[Error], expect: String)(using munit.Location): Unit =
    assert(
      errors.exists(_.message.contains(expect)),
      s"expected a diagnostic containing '$expect', got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )
  private def compiles(errors: List[Error])(using munit.Location): Unit =
    assert(errors.isEmpty, s"expected a clean compile, got: ${errors.map(_.message.linesIterator.mkString(" / "))}")

  test("the page sealer is absent off Scala Native") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[XChaCha20Poly1305]) = PageSealer.prepare(k)
    """),
            "Scala Native only"
    )
  }

  test("XChaCha20-Poly1305 is absent from Node, and AES-256-GCM-SIV is present") {
    refused(
      typeCheckErrors("""
      import kufuli.*
      import kufuli.tests.support.*
      def f(k: SecretKey[XChaCha20Poly1305], n: Nonce[XChaCha20Poly1305]) = k.encrypt(n, bytes(""), bytes(""))
    """),
      "not provided"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      import kufuli.tests.support.*
      def f(k: SecretKey[AES256GCMSIV], n: Nonce[AES256GCMSIV]) = k.encrypt(n, bytes(""), bytes(""))
    """))
  }

  test("OAEP with a separate MGF1 hash is absent from Node, and OAEP over one hash is present") {
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(k: PublicKey[RSA]) = k.encrypt(kufuli.tests.support.bytes("x"), OAEP.Split(SHA256, SHA1))
    """),
      "separate MGF1"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: PublicKey[RSA]) = k.encrypt(kufuli.tests.support.bytes("x"), OAEP(SHA256))
    """))
  }
end NodeSuite
