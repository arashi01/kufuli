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
import scala.scalajs.js.typedarray.byteArray2Int8Array

import boilerplate.Read
import boilerplate.Slice

// node:crypto serves Argon2 (`argon2Sync` and `argon2`, Node 24.7) and has no bcrypt, so a bcrypt hash verifies as
// UnsupportedHash here. This source set is the Node row's alone: a `node:crypto` import reaches no browser artifact.

private[password] object nodeArgon2:
  @js.native
  @JSImport("node:crypto", JSImport.Default)
  object crypto extends js.Object:
    def argon2Sync(algorithm: String, parameters: js.Any): js.Dynamic = js.native
    def argon2(algorithm: String, parameters: js.Any, callback: js.Function2[js.Any | Null, js.Dynamic, Unit]): Unit = js.native

  def options(message: Int8Array, salt: Slice[Read], params: Argon2Params, length: Int): js.Object =
    js.Dynamic.literal(
      message = message,
      nonce = byteArray2Int8Array(salt.toArray),
      parallelism = params.parallelism,
      tagLength = length,
      memory = params.kib,
      passes = params.iterations
    )
end nodeArgon2

private[password] trait Argon2Platform:
  given argon2: Argon2 = new Argon2:
    // The words are staged for node and zeroed once it is done with them; the tag, a key on `deriveKey`'s path, leaves
    // node's buffer as kufuli takes it.
    private[password] def hash(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int): Array[Byte] =
      val message = kufuli.node.staged(password)
      try kufuli.node.taken(nodeArgon2.crypto.argon2Sync("argon2id", nodeArgon2.options(message, salt, params, length)))
      finally kufuli.node.zero(message)
    // The staged words are node's until the callback runs (libuv's pool reads them), so they are zeroed there, or at
    // once when the call itself refuses.
    private[password] def hash(
      password: Slice[Read],
      salt: Slice[Read],
      params: Argon2Params,
      length: Int,
      done: Either[Throwable, Array[Byte]] => Unit): Unit =
      val message = kufuli.node.staged(password)
      val callback: js.Function2[js.Any | Null, js.Dynamic, Unit] = (err, tag) =>
        kufuli.node.zero(message)
        done(kufuli.node.failure(err).toLeft(kufuli.node.taken(tag)))
      try nodeArgon2.crypto.argon2("argon2id", nodeArgon2.options(message, salt, params, length), callback)
      catch
        case t: js.JavaScriptException =>
          kufuli.node.zero(message)
          done(Left(t))
    end hash
end Argon2Platform

// node:crypto's asynchronous Argon2, which the effect tier runs through; each call runs `done` once, from the loop.
private[password] trait Argon2Offload:
  private[password] def hash(
    password: Slice[Read],
    salt: Slice[Read],
    params: Argon2Params,
    length: Int,
    done: Either[Throwable, Array[Byte]] => Unit): Unit

private[password] trait LegacyPlatform:
  given legacy: ImportedHash.Legacy = new ImportedHash.Legacy:
    private[password] def bcrypt(password: Slice[Read], stored: String): Option[Boolean] = None
