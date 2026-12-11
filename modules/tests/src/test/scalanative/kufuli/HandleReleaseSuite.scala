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

import java.lang.ref.Cleaner
import java.util.concurrent.atomic.AtomicInteger

import scala.scalanative.libc.stdlib
import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

/** `Held` over native memory: a destroy never frees under a use, the last use frees once, a dropped
  * handle is freed by the Cleaner, and `take` hands an idle handle over for good. The release
  * poisons the memory before it frees it, so a use that outlived the free would read the poison.
  */
class HandleReleaseSuite extends munit.FunSuite:

  private val canary: Byte = 0x5a

  private def allocate(size: Int, freed: AtomicInteger, cleaner: Option[Cleaner]): Held[Ptr[Byte]] =
    val p = stdlib.malloc(size.toCSize)
    var i = 0 // scalafix:ok DisableSyntax.var; fills native memory a byte at a time
    while i < size do // scalafix:ok
      p(i) = canary
      i += 1
    val release = Release { () =>
      var j = 0 // scalafix:ok
      while j < size do // scalafix:ok
        p(j) = 0xde.toByte
        j += 1
      stdlib.free(p)
      val _ = freed.incrementAndGet()
    }
    val held = Held(p, release)
    cleaner.foreach(c => c.register(held, release): Unit)
    held
  end allocate

  test("an idle destroy frees once, a second destroy neither raises nor frees again, and a use after raises") {
    val freed = AtomicInteger(0)
    val h = allocate(32, freed, None)
    h.destroy()
    h.destroy()
    assertEquals(freed.get(), 1)
    assert(scala.util.Try(h.use(_ => ())).isFailure)
  }

  test("a destroy during a use frees nothing under it, and the use's exit frees once") {
    val freed = AtomicInteger(0)
    val g = allocate(32, freed, None)
    val intact = g.use { p =>
      g.destroy()
      freed.get() == 0 && p(0) == canary && p(31) == canary
    }
    assert(intact)
    assertEquals(freed.get(), 1)
  }

  test("a destroy racing uses on 8 threads frees nothing any use reads, and frees the handle once") {
    val freed = AtomicInteger(0)
    val shared = allocate(4096, freed, None)
    val poisoned = AtomicInteger(0)
    val refusedUses = AtomicInteger(0)
    val running = AtomicInteger(0)
    val overran = AtomicInteger(0)
    // Each thread uses the handle until the destroy refuses it; the bound is checked inside the loop.
    val threads = (1 to 8).map { _ =>
      Thread { () =>
        val _ = running.incrementAndGet()
        var k = 0L // scalafix:ok DisableSyntax.var; the threads' use loop: no allocation between uses
        var refused = false // scalafix:ok
        while !refused && k < 200_000_000L do // scalafix:ok
          try
            shared.use { p =>
              var b = 0 // scalafix:ok
              var intact = true // scalafix:ok
              while b < 4096 do // scalafix:ok
                if p(b) != canary then intact = false
                b += 1
              if !intact then
                val _ = poisoned.incrementAndGet()
            }
          catch case _: IllegalStateException => refused = true
          k += 1
        end while // scalafix:ok DisableSyntax.while
        if refused then refusedUses.incrementAndGet(): Unit else overran.incrementAndGet(): Unit
      }
    }
    threads.foreach(_.start())
    while running.get() < 8 do Thread.`yield`() // scalafix:ok
    Thread.sleep(20)
    shared.destroy()
    threads.foreach(_.join())
    assertEquals((refusedUses.get(), overran.get()), (8, 0), "the destroy landed while all 8 threads were using the handle")
    assertEquals(poisoned.get(), 0)
    assertEquals(freed.get(), 1)
  }

  test("handles dropped without a destroy are freed by the Cleaner after collection") {
    val freed = AtomicInteger(0)
    val cleaner = Some(Cleaner.create())
    val rounds = 20
    val perRound = 5000
    var round = 0 // scalafix:ok DisableSyntax.var; allocates and drops 100,000 handles
    while round < rounds do // scalafix:ok
      var i = 0 // scalafix:ok
      while i < perRound do // scalafix:ok
        allocate(4096, freed, cleaner).use(p => p(0) = 1.toByte)
        i += 1
      System.gc()
      round += 1
    val deadline = System.currentTimeMillis() + 5000
    while freed.get() < (rounds * perRound * 9) / 10 && System.currentTimeMillis() < deadline do // scalafix:ok
      System.gc()
      Thread.sleep(50)
    assert(freed.get() >= (rounds * perRound * 9) / 10, s"released ${freed.get()} of ${rounds * perRound}")
  }

  test("take hands an idle handle over: kufuli frees nothing after, and a use after raises") {
    val freed = AtomicInteger(0)
    val t = allocate(32, freed, Some(Cleaner.create()))
    val taken = t.take()
    assertEquals(freed.get(), 0)
    assertEquals(taken(0), canary)
    assert(scala.util.Try(t.use(_ => ())).isFailure && !t.live)
    t.destroy()
    assertEquals(freed.get(), 0)
    stdlib.free(taken)
  }

  test("a take during a use is refused and frees nothing under the use, and that use's exit frees once") {
    val freed = AtomicInteger(0)
    val u = allocate(32, freed, None)
    val refused = u.use(_ => scala.util.Try(u.take()).isFailure && freed.get() == 0)
    assert(refused)
    assertEquals(freed.get(), 1)
  }
end HandleReleaseSuite
