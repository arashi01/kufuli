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

/** Under an effect tier's import, an operation's direct result type is refused for its effect form,
  * and the effect form compiles.
  */
class TierNegativesSuite extends munit.FunSuite:

  private def tiered(errors: List[Error])(using munit.Location): Unit =
    assert(
      errors.exists(e => e.message.contains("Found:") && e.message.contains("Eff")),
      s"expected the effect type, got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )
  private def compiles(errors: List[Error])(using munit.Location): Unit =
    assert(errors.isEmpty, s"expected a clean compile, got: ${errors.map(_.message.linesIterator.mkString(" / "))}")

  test("under the password tier's import, each password operation's direct result type is refused") {
    val head = "import kufuli.*; import kufuli.password.*; import kufuli.password.effect.given; "
    tiered(typeCheckErrors(head + """def f(h: PasswordHash): PasswordCheck = Password.verify(bytes("x"), h, Argon2Params.default)"""))
    tiered(typeCheckErrors(head + """def f(using Random): PasswordHash = Password.hash(bytes("x"), Argon2Params.default)"""))
    tiered(
      typeCheckErrors(
        head + """def f(h: ImportedHash): Either[UnsupportedHash.type, PasswordCheck] = h.verify(bytes("x"), Argon2Params.default)"""
      )
    )
    tiered(
      typeCheckErrors(
        head + """def f(p: Argon2Params): Either[InvalidParams.type, SecretKey[HMAC[SHA256]]] = Argon2.deriveKey(HMAC(SHA256))(bytes("w"), bytes("salt-salt"), p)"""
      )
    )
    compiles(
      typeCheckErrors(
        head + """def f(h: PasswordHash): boilerplate.effect.UEff[PasswordCheck] = Password.verify(bytes("x"), h, Argon2Params.default)"""
      )
    )
  }

  test("under the effect tier's import, a segment stream's sealer and opener are resources") {
    val head = "import kufuli.*; import kufuli.effect.given; "
    tiered(
      typeCheckErrors(head + """def f(k: SecretKey[ChaCha20Poly1305]): Segments.Sealer[ChaCha20Poly1305] = Segments.sealer(k, bytes(""))""")
    )
    tiered(
      typeCheckErrors(
        head + """def f(k: SecretKey[ChaCha20Poly1305]): Segments.Opener[ChaCha20Poly1305] = Segments.opener(k, bytes(""), bytes(""))"""
      )
    )
    compiles(
      typeCheckErrors(
        head + """def f(k: SecretKey[ChaCha20Poly1305]): boilerplate.effect.EffResource[Nothing, Segments.Sealer[ChaCha20Poly1305]] = Segments.sealer(k, bytes(""))"""
      )
    )
  }
end TierNegativesSuite
