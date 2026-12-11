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

import scala.scalajs.js

import boilerplate.Slice

/** RSA without padding, as a counterparty's own decryption sees a ciphertext before it removes the
  * padding.
  */
object RsaProbe:
  def raw(key: PrivateKey[RSA], ciphertext: Array[Byte]): Array[Byte] =
    val c = nodeCrypto.asInstanceOf[js.Dynamic] // scalafix:ok DisableSyntax.asInstanceOf; the facade is untyped
    PrivateKey.use(key)(h =>
      node.out(c.privateDecrypt(js.Dynamic.literal(key = h, padding = c.constants.RSA_NO_PADDING), node.in(Slice.of(ciphertext))))
    )
