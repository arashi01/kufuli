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

/** RSA encryption: OAEP (RFC 8017 7.1), with MGF1 over the OAEP hash. */
sealed trait RSAEncryption
object RSAEncryption:
  given canEqual: CanEqual[RSAEncryption, RSAEncryption] = CanEqual.derived
final case class OAEP(hash: HashSpec[? <: SHA2]) extends RSAEncryption

@implicitNotFound("RSA encryption is not provided by this kufuli back end")
trait RSACrypt:
  private[kufuli] def encrypt(key: PublicHandle, plaintext: Slice[Read], scheme: RSAEncryption): Array[Byte]
  private[kufuli] def decrypt(key: PrivateHandle, ciphertext: Slice[Read], scheme: RSAEncryption): Option[Array[Byte]]
object RSACrypt extends RSACryptPlatform
