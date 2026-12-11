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

import scala.util.Try

import boilerplate.Slice

import kufuli.*
import kufuli.testkit.DRBG
import kufuli.tests.support.*

/** Content sealed in segments: each opens in order, under its stream's identity, to the final one. */
class SegmentsSuite extends munit.FunSuite:

  given Random = DRBG(bytes("segments suite"))
  private val key = got(SecretKey.of(ChaCha20Poly1305)(Slice.of(Array.tabulate[Byte](32)(i => (i * 7).toByte))))
  private val identity = bytes("backup 2026-12-10")
  private val parts = List("first 64 KiB", "second", "last")
  private val writer = Segments.sealer(key, identity)
  private val sealedParts = parts.zipWithIndex.map((p, i) => writer.seal(bytes(p), last = i == parts.size - 1))
  private def reader(id: Slice[boilerplate.Read]) = Segments.opener(key, writer.header.toSlice, id)

  test("every segment opens in order to what was sealed, and the stream finishes") {
    val r = reader(identity)
    val opened = sealedParts.zipWithIndex.map((s, i) => r.open(s.toSlice, last = i == parts.size - 1).map(x => new String(x.toArray, "UTF-8")))
    assertEquals(opened, parts.map(Right(_)))
    assertEquals(r.finish(), Right(()))
  }

  test("a sealer used after its final segment raises: the stream's key has ended") {
    assert(Try(writer.seal(bytes("more"), last = false)).isFailure)
  }

  test("a stream opened under another identity does not open") {
    assertEquals(reader(bytes("backup 2026-12-11")).open(sealedParts.head.toSlice, last = false).map(_ => ()), Left(AuthFailed))
  }

  test("a stream cut before its final segment does not finish, and a non-final segment presented as the last does not open") {
    val truncated = reader(identity)
    assert(truncated.open(sealedParts.head.toSlice, last = false).isRight)
    assertEquals(truncated.finish(), Left(AuthFailed))
    val cut = reader(identity)
    assert(cut.open(sealedParts.head.toSlice, last = false).isRight)
    assertEquals(cut.open(sealedParts(1).toSlice, last = true).map(_ => ()), Left(AuthFailed))
  }

  test("segments out of order do not open") {
    assertEquals(reader(identity).open(sealedParts(1).toSlice, last = false).map(_ => ()), Left(AuthFailed))
  }
end SegmentsSuite
