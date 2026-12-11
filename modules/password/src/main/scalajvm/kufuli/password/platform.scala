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

import boilerplate.Read
import boilerplate.Slice
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.OpenBSDBCrypt
import org.bouncycastle.crypto.params.Argon2Parameters

// The JDK has neither Argon2 nor bcrypt; BouncyCastle is this module's dependency alone, never core's.

private[password] trait Argon2Platform:
  given argon2: Argon2 = new Argon2:
    private[password] def hash(password: Slice[Read], salt: Slice[Read], params: Argon2Params, length: Int): Array[Byte] =
      val p = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
        .withIterations(params.iterations)
        .withMemoryAsKB(params.kib)
        .withParallelism(params.parallelism)
        .withSalt(salt.toArray)
        .build()
      val generator = new Argon2BytesGenerator
      generator.init(p)
      val out = new Array[Byte](length)
      // The generator reads the copy and retains nothing, so the copy of the password is ours to erase.
      val pw = password.toArray
      try
        val _ = generator.generateBytes(pw, out)
      finally Slice.of(pw).wipe()
      out
    end hash
end Argon2Platform

private[password] trait LegacyPlatform:
  given legacy: ImportedHash.Legacy = new ImportedHash.Legacy:
    // OpenBSDBCrypt clones the password and clears its clone; the copy made here is erased the same way.
    private[password] def bcrypt(password: Slice[Read], stored: String): Option[Boolean] =
      val pw = password.toArray
      try Some(OpenBSDBCrypt.checkPassword(stored, pw))
      finally Slice.of(pw).wipe()

// Empty here: the effect tier runs Argon2 on cats-effect's blocking pool, over the direct form.
private[password] trait Argon2Offload
