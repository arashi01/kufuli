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

import kufuli.tests.support.*

/** Compile-time facts, each asserted on its diagnostic and paired with a control that compiles, so
  * a refusal for an unrelated reason cannot pass.
  */
class NegativesSuite extends munit.FunSuite:

  private def refused(errors: List[Error], expect: String)(using munit.Location): Unit =
    assert(
      errors.exists(_.message.contains(expect)),
      s"expected a diagnostic containing '$expect', got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )
  private def compiles(errors: List[Error])(using munit.Location): Unit =
    assert(errors.isEmpty, s"expected a clean compile, got: ${errors.map(_.message.linesIterator.mkString(" / "))}")

  test("a MAC tag cannot be compared with ==, and signatures can") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(a: Tag[HMAC[SHA256]], b: Tag[HMAC[SHA256]]): Boolean = a == b
    """),
            "cannot be compared"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(a: Signature[Ed25519], b: Signature[Ed25519]): Boolean = a == b
    """))
  }

  test("an RSA signature names its scheme, and an RSA key its size") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[RSA]) = k.sign(bytes("x"))
    """),
            "Default"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[RSA]) = k.sign(bytes("x"), Scheme.RSAPSS(SHA256))
    """))
    refused(typeCheckErrors("""
      import kufuli.*
      val k = RSA.generate()
    """),
            "RSA.Size"
    )
  }

  test("SHA-1 is no signature scheme's hash") {
    refused(typeCheckErrors("""
      import kufuli.*
      val s = Scheme.RSAPKCS1(SHA1)
    """),
            "Required"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      val s = Scheme.RSAPKCS1(SHA256)
    """))
  }

  test("a seed door exists only for the families a seed determines") {
    refused(typeCheckErrors("""
      import kufuli.*
      val k = PrivateKey.of(RSA)(bytes("x"))
    """),
            "no seed form"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      val k = PrivateKey.of(P256)(bytes("x"))
    """),
            "no seed form"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      val ks = (PrivateKey.of(Ed25519)(bytes("x")), PrivateKey.of(X25519)(bytes("x")), PrivateKey.of(MLDSA65)(bytes("x")), PrivateKey.of(MLKEM1024)(bytes("x")))
    """))
  }

  test("a box of one algorithm does not open under a key of another, and one of its own does") {
    refused(
      typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[ChaCha20Poly1305], b: SealedBox[AES256GCM]) = k.open(b, bytes(""))
    """),
      "Found"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES256GCM], b: SealedBox[AES256GCM]) = k.open(b, bytes(""))
    """))
  }

  test("each operation is refused on a key type not entitled to it") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES256GCM]) = k.sign(bytes("x"))
    """),
            "sign"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[HMAC[SHA256]]) = k.seal(bytes("x"), bytes(""))
    """),
            "seal"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[X25519]) = k.sign(bytes("x"))
    """),
            "sign"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[Ed25519], p: PublicKey[Ed25519]) = k.agree(p)
    """),
            "agree"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[P256], p: PublicKey[P384]) = k.agree(p)
    """),
            "Found"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PublicKey[P256]) = k.encapsulate()
    """),
            "encapsulate"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[MLKEM768]) = k.sign(bytes("x"))
    """),
            "sign"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PublicKey[Ed25519], s: Signature[P256]) = k.verify(bytes("x"), s)
    """),
            "Found"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES256GCM]) = k.raw
    """),
            "raw"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(e: PrivateKey[Ed25519], x: PrivateKey[X25519], xp: PublicKey[X25519], p: PrivateKey[P256], pp: PublicKey[P256], kp: PublicKey[MLKEM768], ep: PublicKey[Ed25519]) =
        (e.sign(bytes("x")), x.agree(xp), p.agree(pp), kp.encapsulate(), ep.raw)
    """))
  }

  test("algorithm tags are invariant, and a symmetric key holds a symmetric algorithm alone") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES128GCM]): SecretKey[AES256GCM] = k
    """),
            "Found"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[Ed25519]) = k
    """),
            "Type argument"
    )
  }

  test("the direct result type compiles without the effect import, and the effect type with it") {
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[AES256GCM], b: SealedBox[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.open(b, bytes(""))
    """))
    compiles(typeCheckErrors("""
      import kufuli.*
      import kufuli.effect.given
      def f(k: SecretKey[AES256GCM], b: SealedBox[AES256GCM]): boilerplate.effect.Eff[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.open(b, bytes(""))
    """))
  }

  test("an interop block key cannot seal, an ECB key takes no IV, and a CBC key needs one") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[interop.AES256ECB]) = k.seal(bytes("x"), bytes(""))
    """),
            "seal"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[interop.AES256ECB]) = k.encrypt(bytes("iv"), bytes("x"))
    """),
            "IVSpec"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[interop.AES256CBC]) = k.encrypt(bytes("x"))
    """),
            "ECBSpec"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(e: SecretKey[interop.AES256ECB], c: SecretKey[interop.AES256CBC]) = (e.encrypt(bytes("x")), c.encrypt(bytes("iv"), bytes("x")))
    """))
  }

  test("PKCS#1 v1.5 encrypts to a counterparty's key and has no decryption") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[RSA]) = k.decrypt(bytes("x"), interop.PKCS1v15)
    """),
            "decrypt"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      def f(k: PublicKey[RSA]) = k.encrypt(bytes("x"), interop.PKCS1v15)
    """))
  }
end NegativesSuite
