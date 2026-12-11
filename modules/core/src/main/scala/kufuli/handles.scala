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

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Frees what a back end holds, at most once, whoever asks first: the last use after `destroy`, or
  * on Scala Native the `java.lang.ref.Cleaner` once the owner is collected. It holds what it frees
  * and never the owner, so registering it with a `Cleaner` keeps nothing alive. `disarm` hands the
  * resource to its caller, after which kufuli never frees it.
  */
final private[kufuli] class Release(action: () => Unit) extends Runnable:
  private val done = AtomicBoolean(false)
  def run(): Unit = if done.compareAndSet(false, true) then action()
  def disarm(): Boolean = done.compareAndSet(false, true)

/** A back end's own object - a JCA key, a Node `KeyObject`, an aws-lc `EVP_PKEY*` or prepared
  * context, boilerplate `Secret` bytes - held so that no use runs on freed memory. A use counts
  * itself in and keeps the owner reachable across the call; `destroy` refuses every later use at
  * once and never throws, and the last use in flight frees.
  */
final private[kufuli] class Held[+H](handle: H, release: Release):
  private val uses = AtomicLong(0)
  private val destroyed = AtomicBoolean(false)

  private def leave(): Unit = if uses.decrementAndGet() == 0 && destroyed.get() then release.run()

  def use[B](f: H => B): B =
    val _ = uses.incrementAndGet()
    if destroyed.get() then
      leave()
      throw IllegalStateException("key destroyed") // scalafix:ok DisableSyntax.throw; use after destroy is a programmer error
    try f(handle)
    finally
      leave()
      Platform.fence(this)

  def destroy(): Unit =
    destroyed.set(true)
    if uses.get() == 0 then release.run()

  /** Hands the handle to the caller, who frees it from here: every later use is refused and kufuli
    * never frees it. Raised where a use is in flight (that use then frees it) or the handle is
    * already gone.
    */
  def take(): H =
    destroyed.set(true)
    if uses.get() == 0 && release.disarm() then handle
    else throw IllegalStateException("handle in use or released") // scalafix:ok DisableSyntax.throw; a hand-over racing a use is a programmer error

  def live: Boolean = !destroyed.get()
  override def toString: String = "Held(<key>)"
end Held
