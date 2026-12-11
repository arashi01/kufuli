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
// Outside `kufuli`: `private[kufuli]` grants package access, so these assertions made from inside
// `kufuli` would compile whether or not the primitives are sealed.
package seamcheck

import scala.compiletime.testing.Error
import scala.compiletime.testing.typeCheckErrors

class SeamSuite extends munit.FunSuite:

  private def refused(errors: List[Error], expect: String)(using munit.Location): Unit =
    assert(
      errors.exists(_.message.contains(expect)),
      s"expected a diagnostic containing '$expect', got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )
  private def compiles(errors: List[Error])(using munit.Location): Unit =
    assert(errors.isEmpty, s"expected a clean compile, got: ${errors.map(_.message.linesIterator.mkString(" / "))}")

  test("a back end's primitives are unreachable from outside kufuli, and the operations over them are not") {
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(s: Signing[Ed25519], k: PrivateKey[Ed25519]) = k.use(h => s.sign(h, boilerplate.Slice.of(Array.emptyByteArray), Scheme.Default.ed25519.scheme))
    """),
      "cannot be accessed"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(r: Random) = r.fill(boilerplate.Slice.of(new Array[Byte](4)))
    """),
            "cannot be accessed"
    )
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(k: KDF) = k.expand(SHA256, boilerplate.Slice.of(Array.emptyByteArray), boilerplate.Slice.of(Array.emptyByteArray), 100000)
    """),
      "cannot be accessed"
    )
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(w: Wrap[AES256KW]) = w.unwrap(???, boilerplate.Slice.of(Array.emptyByteArray))
    """),
      "cannot be accessed"
    )
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(h: Hashing[SHA256]) = h.digest(boilerplate.Slice.of(Array.emptyByteArray))
    """),
      "cannot be accessed"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[Ed25519]) = (k.sign(boilerplate.Slice.of(Array.emptyByteArray)), Random.bytes(4), SHA256.digest(boilerplate.Slice.of(Array.emptyByteArray)))
    """))
  }

  test("the Argon2 primitive is unreachable from outside kufuli, so salt custody and PHC encoding cannot be bypassed") {
    refused(
      typeCheckErrors("""
      import kufuli.password.*
      def f(a: Argon2) = a.hash(boilerplate.Slice.of(Array.emptyByteArray), boilerplate.Slice.of(new Array[Byte](16)), Argon2Params.default, 32)
    """),
      "can only be accessed from package kufuli.password"
    )
    compiles(typeCheckErrors("""
      import kufuli.password.*
      def f(using Argon2, kufuli.Random) = Password.hash(boilerplate.Slice.of(Array.emptyByteArray), Argon2Params.default)
    """))
  }

  test("SHA-1 RSA is reached only through the interop tier") {
    refused(
      typeCheckErrors("""
      val s = kufuli.Scheme.RSAPKCS1SHA1
    """),
      "cannot be accessed"
    )
    compiles(typeCheckErrors("""
      val s = kufuli.interop.SHA1withRSA
    """))
  }
end SeamSuite
