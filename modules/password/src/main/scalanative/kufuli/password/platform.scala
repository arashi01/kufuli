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

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import boilerplate.Read
import boilerplate.Slice

import kufuli.awslc.ptr

// libargon2 serves Argon2; aws-lc has no Argon2 and no bcrypt, so a bcrypt hash verifies as UnsupportedHash here.

@extern
private[password] object argon2ffi:
  def argon2id_hash_raw(
    tCost: CUnsignedInt,
    mCost: CUnsignedInt,
    parallelism: CUnsignedInt,
    pwd: Ptr[Byte],
    pwdLen: CSize,
    salt: Ptr[Byte],
    saltLen: CSize,
    hash: Ptr[Byte],
    hashLen: CSize): CInt = extern
end argon2ffi

private[password] trait Argon2Platform:
  given argon2: Argon2 = new Argon2:
    private[password] def hash(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int): Array[Byte] =
      val out = new Array[Byte](length)
      val rc = argon2ffi.argon2id_hash_raw(
        params.iterations.toUInt,
        params.kib.toUInt,
        params.parallelism.toUInt,
        ptr(password),
        password.length.toCSize,
        ptr(salt),
        salt.length.toCSize,
        out.at(0),
        length.toCSize
      )
      // Every parameter was bounded before this call, so a refusal is an anomaly, raised.
      if rc != 0 then throw IllegalStateException(s"argon2id_hash_raw refused bounded parameters: $rc") // scalafix:ok DisableSyntax.throw
      out
    end hash
end Argon2Platform

private[password] trait LegacyPlatform:
  given legacy: ImportedHash.Legacy = new ImportedHash.Legacy:
    private[password] def bcrypt(password: Slice[Read], stored: String): Option[Boolean] = None

// Empty here: the effect tier runs Argon2 on cats-effect's blocking pool, over the direct form.
private[password] trait Argon2Offload
