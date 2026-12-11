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
package kufuli

import scala.compiletime.testing.typeCheckErrors
import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*
import scala.util.Try

import boilerplate.Slice

import kufuli.tests.support.*

@extern
private object pagesC:
  def kufuli_tests_page_loop(pages: Ptr[Byte], count: CInt, size: CSize): CInt = extern
  def kufuli_tests_page_seal(pages: Ptr[Byte], page: Ptr[Byte], size: CSize, identity: Ptr[Byte], identityLen: CSize): CInt = extern
  def kufuli_tests_page_open(pages: Ptr[Byte], page: Ptr[Byte], size: CSize, identity: Ptr[Byte], identityLen: CSize): CInt = extern
  def kufuli_tests_pages_free(pages: Ptr[Byte]): Unit = extern

/** The page sealer from Scala, and its hand-over to an engine's C layer. */
class PageSealerSuite extends munit.FunSuite:

  private def page(size: Int, fill: Byte): Array[Byte] = Array.fill[Byte](size)(fill)

  test("a page seals in place and opens back to its body, and its reserve holds the tag and a nonce of its own") {
    val sealer = PageSealer.prepare(XChaCha20Poly1305.generate())
    val a = page(4096, 7)
    val b = page(4096, 7)
    sealer.seal(Slice.of(a), bytes("page 1"))
    sealer.seal(Slice.of(b), bytes("page 1"))
    assert(!a.take(4096 - 40).forall(_ == 7), "the body is sealed")
    assert(!a.drop(4096 - 24).sameElements(b.drop(4096 - 24)), "two seals of one page draw two nonces")
    assertEquals(sealer.open(Slice.of(a), bytes("page 1")), Right(()))
    assert(a.take(4096 - 40).forall(_ == 7))
    sealer.close()
  }

  test("a page opened under another identity, or altered, is AuthFailed and its body cleared") {
    val sealer = PageSealer.prepare(XChaCha20Poly1305.generate())
    val moved = page(4096, 7)
    sealer.seal(Slice.of(moved), bytes("page 1"))
    assertEquals(sealer.open(Slice.of(moved), bytes("page 2")), Left(AuthFailed))
    assert(moved.take(4096 - 40).forall(_ == 0), "a refused page's body is cleared")
    val altered = page(4096, 7)
    sealer.seal(Slice.of(altered), bytes("page 1"))
    altered(100) = (altered(100) ^ 1).toByte
    assertEquals(sealer.open(Slice.of(altered), bytes("page 1")), Left(AuthFailed))
    sealer.close()
  }

  test("a page with no body before the reserve is refused at seal, and a transient sealer opens only its own pages") {
    val sealer = PageSealer.transient()
    assert(Try(sealer.seal(Slice.of(page(40, 1)), bytes("p"))).isFailure)
    val p = page(512, 3)
    sealer.seal(Slice.of(p), bytes("temp 1"))
    val other = PageSealer.transient()
    assertEquals(other.open(Slice.of(p.clone()), bytes("temp 1")), Left(AuthFailed))
    assertEquals(sealer.open(Slice.of(p), bytes("temp 1")), Right(()))
    sealer.close()
    other.close()
  }

  test("after the hand-over kufuli refuses the sealer, frees nothing at close or collection, and C opens a page Scala sealed and refuses one with no body") {
    val sealer = PageSealer.prepare(XChaCha20Poly1305.generate())
    val p = page(4096, 9)
    sealer.seal(Slice.of(p), bytes("page 7"))
    val handle = sealer.transfer()
    assert(Try(sealer.seal(Slice.of(page(4096, 1)), bytes("page 8"))).isFailure, "a sealer handed over refuses a seal")
    sealer.close()
    System.gc()
    System.gc()
    val id = "page 7".getBytes("UTF-8").nn
    assertEquals(pagesC.kufuli_tests_page_open(handle, p.at(0), p.length.toCSize, id.at(0), id.length.toCSize), 1)
    assert(p.take(4096 - 40).forall(_ == 9))
    assertEquals(pagesC.kufuli_tests_page_loop(handle, 10000, 4096.toCSize), 10000)
    // An engine's C layer reaches kufuli_page_seal and kufuli_page_open with no Scala check before them.
    val bare = page(40, 5)
    assertEquals(pagesC.kufuli_tests_page_seal(handle, bare.at(0), 40.toCSize, id.at(0), id.length.toCSize), 0)
    assertEquals(pagesC.kufuli_tests_page_open(handle, bare.at(0), 39.toCSize, id.at(0), id.length.toCSize), 0)
    assert(bare.forall(_ == 5), "a page with no body is left as it was")
    pagesC.kufuli_tests_pages_free(handle)
  }

  test("the effect tier's import selects the page sealer's effect form, a resource that closes it") {
    val errors = typeCheckErrors(
      """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[XChaCha20Poly1305]): PageSealer = PageSealer.prepare(k)"""
    )
    assert(errors.exists(e => e.message.contains("Found:") && e.message.contains("EffResource")),
           s"expected the effect type, got: ${errors.map(_.message)}"
    )
  }
end PageSealerSuite
