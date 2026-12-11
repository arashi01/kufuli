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

import boilerplate.ErrorTest
import boilerplate.Read
import boilerplate.Slice
import boilerplate.codec
import boilerplate.effect.Eff
import cats.effect.IO

object support:
  def bytes(s: String): Slice[Read] = Slice.of(s.getBytes("UTF-8").nn)
  def unhex(s: String): Array[Byte] = codec.Hex.decode(s).fold(e => throw IllegalArgumentException(e.getMessage), identity) // scalafix:ok DisableSyntax.throw; test vectors are literals
  def hex(s: String): Slice[Read] = Slice.of(unhex(s))
  def hexOf(s: Slice[Read]): String = codec.Hex.encode(s)
  def b64u(s: String): Slice[Read] =
    Slice.of(codec.Base64Url.decode(s).fold(e => throw IllegalArgumentException(e.getMessage), identity)) // scalafix:ok DisableSyntax.throw; test vectors are literals
  def same(a: Slice[Read], b: Slice[Read]): Boolean = a.contentEquals(b)

  /** A Right the case itself established; a Left fails the case where its setup refused. */
  def got[E, A](e: Either[E, A]): A = e.fold(l => throw AssertionError("case setup refused: " + String.valueOf(l)), identity) // scalafix:ok DisableSyntax.throw; a refused setup is the case's failure

  def expectRight[E <: Throwable, A](label: String)(e: Eff[E, A])(using ErrorTest[E]): IO[A] =
    e.either.absolve.flatMap {
      case Right(a)  => IO.pure(a)
      case Left(err) => IO.raiseError(new AssertionError(s"$label: unexpected error $err"))
    }
  @scala.annotation.targetName("expectRightEither")
  def expectRight[E, A](label: String)(e: Either[E, A]): IO[A] =
    IO.fromEither(e.left.map(err => new AssertionError(s"$label: unexpected error $err")))
  def check(cond: Boolean, label: String): IO[Unit] =
    if cond then IO.unit else IO.raiseError(new AssertionError(label))
end support
