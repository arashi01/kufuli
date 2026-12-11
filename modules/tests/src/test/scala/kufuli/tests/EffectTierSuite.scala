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

import java.util.concurrent.atomic.AtomicReference

import scala.compiletime.testing.Error
import scala.compiletime.testing.typeCheckErrors

import boilerplate.effect.Eff
import boilerplate.effect.UEff
import cats.effect.IO
import cats.syntax.all.*

import kufuli.*
import kufuli.effect.given
import kufuli.tests.support.*

/** The effect tier: one import selects the same names returning `Eff`, with the same results. */
class EffectTierSuite extends munit.CatsEffectSuite:

  // Under the import the direct result type is refused, and the mismatch names the effect type. A Unit result is
  // ascribed inside an Option, since a bare Unit ascription would discard the effect value instead of refusing it.
  private def tiered(errors: List[Error])(using munit.Location): Unit =
    assert(
      errors.exists(e => e.message.contains("Found:") && e.message.contains("Eff")),
      s"expected the effect type, got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )

  test("the import selects the effect form of every receiver's operation") {
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: boilerplate.Bytes = Random.bytes(4)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Nonce[AES256GCM] = Nonce.random(AES256GCM)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Digest[SHA256] = SHA256.digest(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Hasher[SHA256] = SHA256.hasher()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: KeyPair[Ed25519] = Ed25519.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: KeyPair[RSA] = RSA.generate(RSA.bits(2048))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[AES256GCM] = AES256GCM.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[AES256KW] = AES256KW.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[HMAC[SHA256]] = HMAC(SHA256).generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(s: SPKI): Either[InvalidKey, PublicKey[Ed25519]] = PublicKey.parse(Ed25519)(s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Raw): Either[InvalidKey, PublicKey[Ed25519]] = PublicKey.parse(Ed25519)(r)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(c: RSA.Components): Either[InvalidKey, PublicKey[RSA]] = PublicKey.of(RSA)(c)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(d: PKCS8): Either[InvalidKey, PrivateKey[Ed25519]] = PrivateKey.parse(Ed25519)(d)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, PrivateKey[Ed25519]] = PrivateKey.of(Ed25519)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(s: SPKI): Either[InvalidKey, ImportedPublicKey] = ImportedPublicKey.parse(s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[AES256GCM]] = SecretKey.of(AES256GCM)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[HMAC[SHA256]]] = SecretKey.of(HMAC(SHA256))(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[AES256KW]] = SecretKey.of(AES256KW)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): SPKI = k.spki"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): Raw = k.raw"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Either[KeyNotExportable.type, PKCS8] = k.pkcs8"""
      )
    )
    tiered(
      typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Option[Unit] = Option(k.destroy())""")
    )
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Signature[Ed25519] = k.sign(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[RSA]): Signature[RSA] = k.sign(bytes("x"), Scheme.RSAPSS(SHA256))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Signer[Ed25519] = k.signer()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519], s: Signature[Ed25519]): Either[SignatureRejected.type, Unit] = k.verify(bytes("x"), s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): Verifier[Ed25519] = k.verifier()"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[RSA]): boilerplate.Bytes = k.encrypt(bytes("x"), OAEP(SHA256))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[RSA]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.decrypt(bytes("x"), OAEP(SHA256))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[X25519], p: PublicKey[X25519]): SharedSecret = k.agree(p)"""
      )
    )
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[MLKEM768]): Encapsulated[MLKEM768] = k.encapsulate()"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[MLKEM768], c: KemCiphertext[MLKEM768]): SharedSecret = k.decapsulate(c)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], n: Nonce[AES256GCM]): boilerplate.Bytes = k.encrypt(n, bytes(""), bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], n: Nonce[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.decrypt(n, bytes(""), bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): SealedBox[AES256GCM] = k.seal(bytes("x"), bytes(""))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], b: SealedBox[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.open(b, bytes(""))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]]): Tag[HMAC[SHA256]] = k.tag(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]], t: Tag[HMAC[SHA256]]): Either[SignatureRejected.type, Unit] = k.verify(bytes("x"), t)"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]]): Authenticator[SHA256] = k.authenticator()"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256KWP], t: SecretKey[AES256GCM]): Either[NotWrappable.type, boilerplate.Bytes] = k.wrap(t)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256KWP]): Either[AuthFailed.type | InvalidKey, SecretKey[AES256GCM]] = k.unwrap(bytes("x"), AES256GCM)"""))
    tiered(
      typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): Option[Unit] = Option(k.destroy())""")
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[AES256GCM]): SealedBox[AES256GCM] = r.seal(bytes("x"), bytes(""))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[AES256GCM], b: SealedBox[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = r.open(b, bytes(""))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(r: Keyring[HMAC[SHA256]]): Tag[HMAC[SHA256]] = r.tag(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[HMAC[SHA256]], t: Tag[HMAC[SHA256]]): Either[SignatureRejected.type, Unit] = r.verify(bytes("x"), t)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: PRK = HKDF.extract(SHA256, bytes("s"), bytes("k"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(p: PRK): boilerplate.Slice[boilerplate.Write] = HKDF.expand(SHA256, p, bytes(""), 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(p: PRK): boilerplate.Slice[boilerplate.Write] = HKDF.expandLabel(SHA256, p, "key", bytes(""), 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: boilerplate.Slice[boilerplate.Write] = PBKDF2.derive(SHA256, bytes("p"), bytes("s"), 1, 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(z: SharedSecret): SecretKey[AES256GCM] = z.deriveKey(SHA256, bytes(""), bytes(""), AES256GCM)"""))
  }

  test("an effect program seals and opens, signs and verifies, and digests as the direct forms do") {
    val program: UEff[Unit] =
      for
        key <- AES256GCM.generate()
        box <- key.seal(bytes("v"), bytes("id"))
        opened <- key.open(box, bytes("id")).either
        wrong <- key.open(box, bytes("other")).either
        pair <- Ed25519.generate()
        sig <- pair.privateKey.sign(bytes("m"))
        verified <- pair.publicKey.verify(bytes("m"), sig).either
        one <- SHA256.digest(bytes("abc"))
      yield
        assertEquals(opened.map(_.contentEquals(bytes("v"))), Right(true))
        assertEquals(wrong, Left(AuthFailed))
        assertEquals(verified, Right(()))
        assertEquals(one, kufuli.HashSpec.digest(SHA256)(bytes("abc")))
    program.absolve
  }

  test("a destroy racing signs: each sign completes and verifies or is refused as a destroyed key's use, and none succeeds after") {
    val pair = KeyType.generate(kufuli.Ed25519)()
    val signs = (1 to 2000).toList.traverse(_ => (IO.cede *> IO.delay(PrivateKey.sign(pair.privateKey)(bytes("m")))).attempt)
    (signs, IO.cede *> IO.delay(PrivateKey.destroy(pair.privateKey)())).parTupled.map { (results, _) =>
      results.foreach {
        case Right(sig) => assertEquals(PublicKey.verify(pair.publicKey)(bytes("m"), sig), Right(()))
        case Left(e)    => assertEquals(e.getMessage, "key destroyed")
      }
      assert(scala.util.Try(PrivateKey.sign(pair.privateKey)(bytes("m"))).isFailure)
    }
  }

  // The pool renames the compute worker it turns into a blocker, so the case first yields to a compute
  // worker and notes its name, then requires a blocker's name other than the noted one.
  test("PBKDF2's effect form derives on the blocking pool where the platform has one") {
    TestPlatform.blockingPool.fold(IO.unit) { onBlockingPool =>
      val seen = AtomicReference[String]("")
      given KDF = Probe.recordingKdf(seen)
      (IO.cede *> IO.delay(Thread.currentThread().getName)).flatMap { before =>
        PBKDF2.derive(SHA256, bytes("password"), bytes("salt"), 1, 32).absolve.map { _ =>
          assert(onBlockingPool(seen.get) && seen.get != before, s"derived on ${seen.get}, after $before")
        }
      }
    }
  }
end EffectTierSuite
