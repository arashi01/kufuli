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

import java.util.concurrent.atomic.AtomicReference

import boilerplate.Read
import boilerplate.Slice

/** What the suites reach inside kufuli: private layouts, and capabilities that note where they ran. */
object Probe:
  def label(l: String, length: Int): Slice[Read] = HKDF.label(l, Slice.of(Array.emptyByteArray), length)

  /** X25519's low-order point 0 as an SPKI: the SPKI door must refuse it as the raw door does. */
  def zeroX25519Spki: SPKI = SPKI(Slice.of(DER.spkiOf(DER.Alg.X25519, new Array[Byte](32))))

  /** The platform's KDF, recording the thread PBKDF2 runs on. */
  def recordingKdf(seen: AtomicReference[String]): KDF =
    val k = summon[KDF]
    new KDF:
      private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte] = k.extract(hash, salt, ikm)
      private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte] =
        k.expand(hash, prk, info, length)
      private[kufuli] def pbkdf2(
        hash: HashSpec[? <: SHA2 | SHA1],
        password: Slice[Read],
        salt: Slice[Read],
        iterations: Int,
        length: Int): Array[Byte] =
        seen.set(Thread.currentThread().getName)
        k.pbkdf2(hash, password, salt, iterations, length)
    end new
  end recordingKdf
end Probe
