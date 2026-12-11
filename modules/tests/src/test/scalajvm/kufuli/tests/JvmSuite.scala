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
import scala.util.Try

import kufuli.*
import kufuli.tests.support.*

/** The JVM back end's own cases, and one negative per capability the JDK lacks. */
class JvmSuite extends munit.FunSuite:

  private def refused(errors: List[Error], expect: String)(using munit.Location): Unit =
    assert(
      errors.exists(_.message.contains(expect)),
      s"expected a diagnostic containing '$expect', got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )
  private def compiles(errors: List[Error])(using munit.Location): Unit =
    assert(errors.isEmpty, s"expected a clean compile, got: ${errors.map(_.message.linesIterator.mkString(" / "))}")

  test("a destroyed symmetric key's bytes are wiped, and its JCA object refuses its encoding") {
    val raw = Array.fill[Byte](32)(7)
    val (key, jca) = JvmProbe.heldSecret(raw)
    key.destroy()
    assert(jca.isDestroyed && raw.forall(_ == 0))
    assert(Try(jca.getEncoded).isFailure)
  }

  test("a key held where its bytes cannot leave exports as KeyNotExportable") {
    assertEquals(JvmProbe.heldKey.pkcs8.map(_ => ()), Left(KeyNotExportable))
  }

  test("XChaCha20-Poly1305 and AES-256-GCM-SIV are absent from the JDK, and ChaCha20-Poly1305 is present") {
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[XChaCha20Poly1305], n: Nonce[XChaCha20Poly1305]) = k.encrypt(n, bytes(""), bytes(""))
    """),
      "not provided"
    )
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES256GCMSIV], n: Nonce[AES256GCMSIV]) = k.encrypt(n, bytes(""), bytes(""))
    """),
      "not provided"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[ChaCha20Poly1305], n: Nonce[ChaCha20Poly1305]) = k.encrypt(n, bytes(""), bytes(""))
    """))
  }

  test("the JDK derives no public key from a private one") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[Ed25519]) = k.publicKey()
    """),
            "not provided"
    )
  }
end JvmSuite
