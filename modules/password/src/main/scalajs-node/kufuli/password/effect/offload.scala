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
package kufuli.password.effect

import boilerplate.Read
import boilerplate.Slice
import boilerplate.effect.Eff
import boilerplate.effect.UEff
import cats.effect.IO

import kufuli.*
import kufuli.password.*

// The module's work that holds a thread runs on libuv's pool here, through node:crypto's asynchronous forms: Scala.js
// has one thread, and `IO.blocking` runs on it, holding the event loop for an Argon2id's whole cost.
private[effect] trait OffloadPlatform:
  def argon2(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int)(using a: Argon2): UEff[Array[Byte]] =
    IO.async_(done => a.hash(password, salt, params, length, done))

  // node:crypto has no bcrypt, so the table's entry is empty and there is no work to move.
  def bcrypt(password: Slice[Read], stored: String)(using l: ImportedHash.Legacy): UEff[Option[Boolean]] =
    Eff.suspend(l.bcrypt(password, stored))
  protected def octets(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    k: KDF
  ): UEff[Array[Byte]] =
    IO.async_(done => k.pbkdf2(hash, password, salt, iterations, length, done))
