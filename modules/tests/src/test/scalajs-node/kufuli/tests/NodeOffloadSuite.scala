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

import scala.collection.mutable.ListBuffer
import scala.concurrent.duration.*
import scala.scalajs.js
import scala.scalajs.js.annotation.JSImport

import boilerplate.Slice
import boilerplate.effect.*
import cats.effect.IO
import cats.syntax.all.*
import world.quantity.Measure

import kufuli.*
import kufuli.password.*
import kufuli.tests.support.*

// node:crypto's CommonJS exports, which a test wraps in place; `syncBuiltinESMExports` carries the wrapped functions into
// the ES module namespace kufuli imports, which is not writable itself.
@js.native @JSImport("node:crypto", JSImport.Default)
private object cryptoExports extends js.Object
@js.native @JSImport("node:module", JSImport.Default)
private object nodeModule extends js.Object:
  def syncBuiltinESMExports(): Unit = js.native

// Node's event loop while the effect tier's work that holds a thread runs: a 1 ms timer keeps
// ticking, since the work runs on libuv's pool. Run on the loop, as `IO.blocking` runs it on
// Scala.js, the timer could not tick until the work ended. And every buffer a secret crosses
// node:crypto in is zero once the work is done.
class NodeOffloadSuite extends munit.CatsEffectSuite:

  // The work's result and the ticks a 1 ms timer made while it ran.
  private def served[A](work: IO[A]): IO[(A, Int)] =
    for
      n <- IO.ref(0)
      ticker <- (IO.sleep(1.millis) *> n.update(_ + 1)).foreverM.void.start
      _ <- IO.sleep(10.millis)
      before <- n.get
      a <- work
      after <- n.get
      _ <- ticker.cancel
    yield (a, after - before)
  // Each work below runs tens of milliseconds or more, so a loop left free ticks many times.
  private val freely = 3

  private val password = bytes("pencil")
  private val salt = bytes("a salt of sixteen")

  test("RSA generation and PBKDF2, octets and a key, leave the event loop serving timers and give the direct forms' results") {
    import kufuli.effect.given
    (
      served(RSA.generate(RSA.bits(3072)).absolve),
      served(PBKDF2.derive(SHA256, password, salt, 600_000, 32).absolve),
      served(PBKDF2.derive(SHA256, password, salt, 600_000, HMAC(SHA256)).absolve)
    ).tupled.map { case ((pair, rsaTicks), (octets, octetsTicks), (key, keyTicks)) =>
      assert(rsaTicks >= freely && octetsTicks >= freely && keyTicks >= freely, s"ticks: RSA $rsaTicks, octets $octetsTicks, key $keyTicks")
      val signature = PrivateKey.sign(pair.privateKey)(bytes("m"), Scheme.RSAPSS(SHA256))
      assertEquals(PublicKey.verify(pair.publicKey)(bytes("m"), signature, Scheme.RSAPSS(SHA256)), Right(()))
      assert(octets.contentEquals(PBKDF2.direct.derive(PBKDF2)(SHA256, password, salt, 600_000, 32)))
      val reference = PBKDF2.direct.derive(PBKDF2)(SHA256, password, salt, 600_000, HMAC(SHA256))
      assertEquals(SecretKey.verify(key)(bytes("m"), SecretKey.tag(reference)(bytes("m"))), Right(()))
    }
  }

  test("Argon2id's hash, verify and key from words, and an imported Django hash, leave the event loop serving timers") {
    import kufuli.password.effect.given
    val words = bytes("correct horse battery staple")
    val django = got(ImportedHash.parse("pbkdf2_sha256$600000$seasalt42$3vG9RU54E+2DrR6zGvo+tlqukUdyX/OQFDNj+NrxJyA="))
    served(Password.hash(words, Argon2Params.default).absolve).flatMap { (stored, hashTicks) =>
      (
        served(Password.verify(words, stored, Argon2Params.default).absolve),
        served(Argon2.deriveKey(HMAC(SHA256))(words, bytes("escrow salt, stored with the record"), Argon2Params.default).either.absolve),
        served(django.verify(words, Argon2Params.default).either.absolve)
      ).tupled.map { case ((checked, verifyTicks), (key, keyTicks), (imported, importTicks)) =>
        assert(
          hashTicks >= freely && verifyTicks >= freely && keyTicks >= freely && importTicks >= freely,
          s"ticks: hash $hashTicks, verify $verifyTicks, key $keyTicks, Django $importTicks"
        )
        assertEquals(checked, PasswordCheck.Verified(None))
        assert(key.isRight)
        assertEquals(imported, Right(PasswordCheck.Verified(Some(Argon2Params.default))))
      }
    }
  }

  test("the streamed digest hands the event loop back between chunks of a 64 MiB source that never waits, and is the one-shot digest") {
    import kufuli.effect.given
    val chunk = Slice.of(Array.tabulate[Byte](1 << 20)(i => (i * 31).toByte))
    val chunks = Iterator.fill(64)(chunk)
    served(SHA256.digest(Eff.suspend(Option.when(chunks.hasNext)(chunks.next())), (_: Long) => Eff.unit).absolve).map { (digest, ticks) =>
      assert(ticks >= freely, s"ticks: $ticks")
      val whole = HashSpec.digest(SHA256)(Slice.of(Array.fill(64)(chunk.toArray).flatten))
      assert(digest.toSlice.contentEquals(whole.toSlice))
    }
  }

  // A buffer is clean when it holds octets and every one is zero.
  private def zero(b: js.Dynamic): Boolean =
    val n = b.length.asInstanceOf[Int] // scalafix:ok DisableSyntax.asInstanceOf; a typed array's length
    n > 0 && (0 until n).forall(i => b.selectDynamic(i.toString).asInstanceOf[Int] == 0) // scalafix:ok DisableSyntax.asInstanceOf; an octet

  // Calls node:crypto's own function of that name, as it was before any wrapping.
  private trait Through:
    def apply(name: String, args: js.Any*): js.Dynamic

  // Wraps node:crypto's functions for the length of `work`, keeping the buffers `wrap` names, and restores them after.
  private def wrapped[A](names: List[String])(wrap: (js.Dynamic, Through, ListBuffer[(String, js.Dynamic)]) => Unit)(
    work: IO[A]
  ): IO[List[(String, js.Dynamic)]] =
    IO.defer {
      val m = cryptoExports.asInstanceOf[js.Dynamic] // scalafix:ok DisableSyntax.asInstanceOf; the module is untyped
      val kept = ListBuffer.empty[(String, js.Dynamic)]
      val original = names.map(n => n -> m.selectDynamic(n)).toMap
      val through = new Through:
        def apply(name: String, args: js.Any*): js.Dynamic = original(name).applyDynamic("call")((m: js.Any) +: args*)
      wrap(m, through, kept)
      nodeModule.syncBuiltinESMExports()
      def restore(): Unit =
        original.foreach((name, f) => m.updateDynamic(name)(f))
        nodeModule.syncBuiltinESMExports()
      work.guarantee(IO.delay(restore())).map(_ => kept.toList)
    }

  test(
    "every buffer kufuli stages a secret in for node - PBKDF2's password and Argon2's words either way, HKDF's salt and PRK - is zero after"
  ) {
    import kufuli.effect.given
    import kufuli.password.effect.given
    val names = List("pbkdf2", "pbkdf2Sync", "argon2", "argon2Sync", "createHmac")
    val work = (
      PBKDF2.derive(SHA256, password, salt, 1000, 32).absolve,
      Password.hash(bytes("correct horse"), got(Argon2Params.of(Measure.Mebibyte(19), 2, 1))).absolve
    ).tupled.flatMap { _ =>
      IO.delay {
        val _ = PBKDF2.direct.derive(PBKDF2)(SHA256, password, salt, 1000, 32)
        val _ = Password.hash(Password)(bytes("correct horse"), got(Argon2Params.of(Measure.Mebibyte(19), 2, 1)))
        val prk = HKDF.extract(HKDF)(SHA256, bytes("a secret salt"), bytes("input keying material"))
        val _ = HKDF.expand(HKDF)(SHA256, prk, bytes("info"), 32)
      }
    }
    wrapped(names) { (m, through, kept) =>
      m.pbkdf2 = js.Any.fromFunction6((p: js.Dynamic, s: js.Any, i: js.Any, l: js.Any, d: js.Any, cb: js.Any) =>
        kept += ("pbkdf2's password" -> p); through("pbkdf2", p, s, i, l, d, cb)
      )
      m.pbkdf2Sync = js.Any.fromFunction5((p: js.Dynamic, s: js.Any, i: js.Any, l: js.Any, d: js.Any) =>
        kept += ("pbkdf2Sync's password" -> p); through("pbkdf2Sync", p, s, i, l, d)
      )
      m.argon2 = js.Any.fromFunction3((a: js.Any, o: js.Dynamic, cb: js.Any) =>
        kept += ("argon2's words" -> o.message); through("argon2", a, o, cb)
      )
      m.argon2Sync = js.Any.fromFunction2((a: js.Any, o: js.Dynamic) =>
        kept += ("argon2Sync's words" -> o.message); through("argon2Sync", a, o)
      )
      m.createHmac = js.Any.fromFunction2((h: js.Any, k: js.Dynamic) =>
        if js.typeOf(k) == "object" && !js.isUndefined(k.byteLength) then kept += ("an HMAC key kufuli staged" -> k)
        through("createHmac", h, k)
      )
    }(work).map { kept =>
      val dirty = kept.filterNot((_, b) => zero(b)).map(_._1).distinct
      assertEquals(kept.map(_._1).distinct.sorted,
                   List("an HMAC key kufuli staged", "argon2's words", "argon2Sync's words", "pbkdf2's password", "pbkdf2Sync's password")
      )
      assertEquals(dirty, Nil)
    }
  }

  test("every secret node hands kufuli, and every key kufuli hands node, is zero in node's buffer after the work") {
    val names = List("diffieHellman", "encapsulate", "decapsulate", "privateDecrypt", "publicEncrypt", "createCipheriv", "createDecipheriv")
    val m0 = cryptoExports.asInstanceOf[js.Dynamic] // scalafix:ok DisableSyntax.asInstanceOf; the module is untyped
    // The secret and private key objects' prototypes, from keys made before any function is wrapped.
    val protos = List(m0.createSecretKey(new js.typedarray.Int8Array(32)), m0.generateKeyPairSync("x25519").privateKey)
      .map(k => js.Object.getPrototypeOf(k.asInstanceOf[js.Object]).asInstanceOf[js.Dynamic]) // scalafix:ok DisableSyntax.asInstanceOf; a KeyObject
    val exports = protos.map(_.selectDynamic("export"))
    val work = IO.delay {
      val (a, b) = (X25519.generate(), X25519.generate())
      val kem = MLKEM768.generate()
      val enc = kem.publicKey.encapsulate()
      val rsa = RSA.generate(RSA.bits(2048))
      val oaep = rsa.publicKey.encrypt(bytes("a key in transport"), OAEP(SHA256))
      val kek = AES256KW.generate()
      val sealedKey = got(kek.wrap(AES256GCM.generate()))
      val _ = (a.privateKey.agree(b.publicKey),
               kem.privateKey.decapsulate(enc.ciphertext),
               rsa.privateKey.decrypt(oaep.toSlice, OAEP(SHA256)),
               kek.unwrap(sealedKey.toSlice, AES256GCM),
               Ed25519.generate().privateKey.pkcs8
      )
    }
    wrapped(names) { (m, through, kept) =>
      def keep(label: String)(b: js.Dynamic): js.Dynamic =
        if b.length.asInstanceOf[Int] > 0 then kept += (label -> b) // scalafix:ok DisableSyntax.asInstanceOf; a Buffer's length
        b
      m.diffieHellman = js.Any.fromFunction1((o: js.Any) => keep("an agreed secret")(through("diffieHellman", o)))
      m.encapsulate = js.Any.fromFunction1((k: js.Any) =>
        val r = through("encapsulate", k)
        val _ = keep("an encapsulated secret")(r.sharedKey)
        r
      )
      m.decapsulate = js.Any.fromFunction2((k: js.Any, ct: js.Any) => keep("a decapsulated secret")(through("decapsulate", k, ct)))
      m.privateDecrypt = js.Any.fromFunction2((o: js.Any, d: js.Any) => keep("an RSA-OAEP decryption")(through("privateDecrypt", o, d)))
      m.publicEncrypt = js.Any.fromFunction2((o: js.Any, d: js.Dynamic) =>
        val _ = keep("an RSA-OAEP plaintext kufuli staged")(d)
        through("publicEncrypt", o, d)
      )
      def wrapping(name: String, ciphered: js.Dynamic => Unit) = js.Any.fromFunction3((n: js.Any, k: js.Any, iv: js.Any) =>
        val ci = through(name, n, k, iv)
        if String.valueOf(n).contains("wrap") then ciphered(ci)
        ci
      )
      m.createCipheriv = wrapping(
        "createCipheriv",
        ci =>
          val update = ci.update
          ci.update = js.Any.fromFunction1((d: js.Dynamic) =>
            val _ = keep("a wrap's target kufuli staged")(d)
            update.applyDynamic("call")(ci, d)
          )
      )
      m.createDecipheriv = wrapping(
        "createDecipheriv",
        d =>
          val (update, last) = (d.update, d.selectDynamic("final"))
          d.update = js.Any.fromFunction1((x: js.Any) => keep("an unwrapped key's octets")(update.applyDynamic("call")(d, x)))
          d.updateDynamic("final")(js.Any.fromFunction0(() => keep("an unwrapped key's octets")(last.applyDynamic("call")(d))))
      )
      protos
        .zip(exports)
        .foreach((p, f) =>
          p.updateDynamic("export")(
            js.ThisFunction.fromFunction2((self: js.Dynamic, o: js.Any) => keep("a key's export")(f.applyDynamic("call")(self, o)))
          )
        )
    }(work.guarantee(IO.delay(protos.zip(exports).foreach((p, f) => p.updateDynamic("export")(f))))).map { kept =>
      val dirty = kept.filterNot((_, b) => zero(b)).map(_._1).distinct
      assertEquals(kept.map(_._1).distinct.size, 8, kept.map(_._1).distinct.mkString(", "))
      assertEquals(dirty, Nil)
    }
  }
end NodeOffloadSuite
