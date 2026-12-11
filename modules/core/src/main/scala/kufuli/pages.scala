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

import scala.annotation.implicitNotFound

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

/** A prepared AEAD whose per-page calls are C, for an engine that seals every page it writes - a
  * database's pages and log frames - with no managed code per page. XChaCha20-Poly1305 with a fresh
  * random 24-byte nonce per seal, so a rewritten page never reuses a nonce and no counter is kept;
  * the page's identity is the associated data. Layout, in place:
  * `ciphertext || tag(16) || nonce(24)`, so the reserve is 40 bytes. Scala Native only:
  * `transfer()` hands the prepared context to the engine's C layer (`kufuli_pages.h`), which then
  * owns it.
  */
final class PageSealer private[kufuli] (private[kufuli] val engine: PageSealer.Engine):
  /** Bytes the engine reserves at the end of every page for the nonce and tag. */
  def reserve: Int = PageSealer.reserve

  /** Seals `page`'s first `page.length - reserve` bytes in place, writing tag and nonce into the
    * reserve.
    */
  def seal(page: Slice[Write], identity: Slice[Read]): Unit =
    require(page.length > reserve, s"a page holds a body before its $reserve-byte reserve")
    engine.seal(page, identity)

  /** Opens in place; a page that does not authenticate is refused and its body cleared. */
  def open(page: Slice[Write], identity: Slice[Read]): Either[AuthFailed.type, Unit] =
    if engine.open(page, identity) then Right(()) else Left(AuthFailed)

  /** Frees the prepared context; a transient sealer's key goes with it. Also freed at collection. */
  def close(): Unit = engine.close()
end PageSealer

object PageSealer extends PageSealerTransfer:
  val reserve: Int = 40

  @implicitNotFound("the page sealer is provided on Scala Native only (aws-lc XChaCha20-Poly1305 from C)")
  trait Engines:
    private[kufuli] def prepare(key: SecretHandle): Engine
  object Engines extends PageSealerPlatform

  trait Engine:
    private[kufuli] def seal(page: Slice[Write], identity: Slice[Read]): Unit
    private[kufuli] def open(page: Slice[Write], identity: Slice[Read]): Boolean
    private[kufuli] def close(): Unit

    /** The prepared context, released to its new owner (Native: `kufuli_pages *`). */
    private[kufuli] def transfer(): PageHandle

  extension (door: PageSealer.type)
    /** A sealer under a data key. */
    def prepare(key: SecretKey[XChaCha20Poly1305])(using e: Engines): PageSealer = new PageSealer(key.use(e.prepare))

    /** A sealer for a temporary file under a key of its own that is never stored: it lives in the
      * prepared context only and is gone at `close`.
      */
    def transient()(using e: Engines, r: Random): PageSealer =
      val k = XChaCha20Poly1305.generate()
      try new PageSealer(k.use(e.prepare))
      finally k.destroy()
end PageSealer
