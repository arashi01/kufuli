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
package kufuli.password

import scala.scalajs.js
import scala.scalajs.js.annotation.JSImport
import scala.scalajs.js.typedarray.Int8Array
import scala.scalajs.js.typedarray.Uint8Array
import scala.scalajs.js.typedarray.byteArray2Int8Array
import scala.scalajs.js.typedarray.int8Array2ByteArray

import boilerplate.Read
import boilerplate.Slice

// node:crypto serves Argon2 (`argon2Sync`, Node 24.7) and has no bcrypt, so a bcrypt hash verifies as
// UnsupportedHash here. This source set is the Node row's alone: a `node:crypto` import reaches no browser artifact.

private[password] object nodeArgon2:
  @js.native
  @JSImport("node:crypto", JSImport.Default)
  object crypto extends js.Object:
    def argon2Sync(algorithm: String, parameters: js.Any): Uint8Array = js.native

  def u8(a: Array[Byte]): Uint8Array =
    val i8 = byteArray2Int8Array(a)
    new Uint8Array(i8.buffer, i8.byteOffset, i8.length)
  def bytes(u: Uint8Array): Array[Byte] = int8Array2ByteArray(new Int8Array(u.buffer, u.byteOffset, u.length))
  def zero(u: Uint8Array): Unit = (0 until u.length).foreach(i => u(i) = 0.toShort)
end nodeArgon2

private[password] trait Argon2Platform:
  given argon2: Argon2 = new Argon2:
    private[password] def hash(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int): Array[Byte] =
      // The password is copied twice, into an array and a JS buffer: each is erased once the next holds it. The tag
      // is the key on `deriveKey`'s path, so Node's own buffer is erased once the array holds it.
      val pw = password.toArray
      val message = nodeArgon2.u8(pw)
      Slice.of(pw).wipe()
      val tag =
        try
          nodeArgon2.crypto.argon2Sync(
            "argon2id",
            js.Dynamic.literal(
              message = message,
              nonce = nodeArgon2.u8(salt.toArray),
              parallelism = params.parallelism,
              tagLength = length,
              memory = params.kib,
              passes = params.iterations
            )
          )
        finally nodeArgon2.zero(message)
      val out = nodeArgon2.bytes(tag)
      nodeArgon2.zero(tag)
      out
    end hash
end Argon2Platform

private[password] trait LegacyPlatform:
  given legacy: ImportedHash.Legacy = new ImportedHash.Legacy:
    private[password] def bcrypt(password: Slice[Read], stored: String): Option[Boolean] = None
