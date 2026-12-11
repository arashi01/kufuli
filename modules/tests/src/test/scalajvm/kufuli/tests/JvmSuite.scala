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

  test("secp256k1 and Keccak-256 are absent from the JDK, and P-256 and SHA3-256 are present") {
    refused(typeCheckErrors("""
      import kufuli.*
      val pair = Secp256k1.generate()
    """),
            "not provided"
    )
    refused(typeCheckErrors("""
      import kufuli.*
      val d = Keccak256.digest(bytes("abc"))
    """),
            "not provided"
    )
    compiles(typeCheckErrors("""
      import kufuli.*
      val pair = P256.generate()
      val d = SHA3_256.digest(bytes("abc"))
    """))
  }

  test("the page sealer is absent off Scala Native") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: SecretKey[XChaCha20Poly1305]) = PageSealer.prepare(k)
    """),
            "Scala Native only"
    )
  }

  test("the JDK derives no public key from a private one") {
    refused(typeCheckErrors("""
      import kufuli.*
      def f(k: PrivateKey[Ed25519]) = k.publicKey()
    """),
            "not provided"
    )
  }

  // Bytes allocated on this thread per use, over 50,000 uses after 20,000 to warm the JIT.
  private def perUse(use: Int => Unit): Long =
    val threads = java.lang.management.ManagementFactory.getThreadMXBean.nn.asInstanceOf[com.sun.management.ThreadMXBean] // scalafix:ok DisableSyntax.asInstanceOf; the JDK's allocation counter is on its own interface
    var i = 0 // scalafix:ok DisableSyntax.var; a measured loop: no closure or boxing of its own
    while i < 20000 do // scalafix:ok DisableSyntax.while
      use(i)
      i += 1
    val id = Thread.currentThread().nn.threadId()
    val before = threads.getThreadAllocatedBytes(id)
    while i < 70000 do // scalafix:ok DisableSyntax.while
      use(i)
      i += 1
    (threads.getThreadAllocatedBytes(id) - before) / 50000
  end perUse

  test("a prepared AES header protector allocates under 64 bytes per mask, and a record cipher under 2,048 per 64-byte record") {
    val sample = hex("d1b1c98dd7689fb8ec11d242b123dc9b")
    val mask = boilerplate.Slice.of(new Array[Byte](5))
    val aes = AES128GCM.generate().headerProtector()
    val maskBytes = perUse(_ => aes.mask(sample, mask))
    aes.close()
    assert(maskBytes < 64, s"$maskBytes bytes per AES mask")
    val record = AES256GCM.generate().cipher(AeadLimits.of(1_000_000, 1L << 40, 1))
    val iv = boilerplate.Slice.of(new Array[Byte](12))
    val nonce = new Array[Byte](12)
    val plain = boilerplate.Slice.of(new Array[Byte](64))
    val sealedRecord = boilerplate.Slice.of(new Array[Byte](80))
    val recordBytes = perUse { n =>
      Nonce.xorInto(iv, n.toLong, boilerplate.Slice.of(nonce))
      val _ = record.encrypt(sealedRecord, plain, plain.take(0), boilerplate.Slice.of(nonce))
    }
    record.close()
    assert(recordBytes < 2048, s"$recordBytes bytes per 64-byte record")
  }

  test("OAEP over SHA-256 with MGF1 over SHA-1 opens what it seals, and is refused under plain OAEP over SHA-256") {
    val pair = RSA.generate(RSA.bits(2048))
    val ciphertext = pair.publicKey.encrypt(bytes("a submission key"), OAEP.Split(SHA256, SHA1))
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, OAEP.Split(SHA256, SHA1)).map(same(_, bytes("a submission key"))), Right(true))
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, OAEP(SHA256)).map(_ => ()), Left(AuthFailed))
  }
end JvmSuite
