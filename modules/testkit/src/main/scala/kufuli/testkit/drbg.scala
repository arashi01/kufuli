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
package kufuli.testkit

import scala.annotation.tailrec

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

import kufuli.*

/** A deterministic `Random` for tests: HMAC-DRBG (NIST SP 800-90A 10.1.2) over HMAC-SHA-256,
  * instantiated from the seed and never reseeded. The same seed and the same order of draws give
  * the same bytes on every platform.
  */
object DRBG:
  def apply(seed: Slice[Read])(using MAC[SHA256]): Random =
    val state = State()
    state.update(seed.toArray)
    Random.of(state.generate)

  final private class State(using MAC[SHA256]):
    // The generator's key and value, which each draw advances: `Random` hands its source only the buffer to fill.
    private var key = new Array[Byte](32) // scalafix:ok DisableSyntax.var
    private var value = Array.fill[Byte](32)(1) // scalafix:ok DisableSyntax.var

    private def keyed[A](f: SecretKey[HMAC[SHA256]] => A): A =
      val handle = demand(SecretKey.of(HMAC(SHA256))(Slice.of(key)))
      try f(handle)
      finally handle.destroy()

    private def hmac(data: Array[Byte]): Array[Byte] = keyed(_.tag(Slice.of(data)).octets)

    def update(data: Array[Byte]): Unit =
      key = hmac(value ++ (0.toByte +: data))
      value = hmac(value)
      if data.nonEmpty then
        key = hmac(value ++ (1.toByte +: data))
        value = hmac(value)

    def generate(dst: Slice[Write]): Unit =
      keyed { handle =>
        @tailrec def emit(written: Int): Unit =
          if written < dst.length then
            value = handle.tag(Slice.of(value)).octets
            val n = math.min(value.length, dst.length - written)
            val _ = Slice.of(value).take(n).copyInto(dst.drop(written))
            emit(written + n)
        emit(0)
      }
      update(Array.emptyByteArray)
  end State
end DRBG
