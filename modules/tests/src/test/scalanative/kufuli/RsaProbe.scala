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

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import boilerplate.Slice

/** RSA without padding, as a counterparty's own decryption sees a ciphertext before it removes the
  * padding.
  */
object RsaProbe:
  // aws-lc's RSA_NO_PADDING.
  private val noPadding = 3
  def raw(key: PrivateKey[RSA], ciphertext: Array[Byte]): Array[Byte] =
    val out = new Array[Byte](ciphertext.length)
    val n = stackalloc[CSize]()
    !n = out.length.toCSize
    val rc = PrivateKey.use(key)(h =>
      shim.kufuli_rsa_crypt(0, h, noPadding, 0, 0, awslc.ptr(Slice.of(ciphertext)), ciphertext.length.toCSize, out.at(0), n)
    )
    assert(rc == 1, "raw RSA decryption refused")
    out.take((!n).toInt)
end RsaProbe
