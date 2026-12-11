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
package kufuli.tests

import scala.compiletime.testing.typeCheckErrors
import scala.compiletime.testing.typeChecks

import world.quantity.Measure

import kufuli.*
import kufuli.password.*
import kufuli.testkit.DRBG
import kufuli.tests.support.*

class PasswordVectorSuite extends munit.FunSuite:

  // libargon2's own vector (src/test.c:233-236): t=2, m=64 MiB, p=1, "password", "somesalt".
  private val reference = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
  private val light = got(Argon2Params.of(Measure.Kibibyte(512), 1, 1))
  // Django's strings, computed by Python's hashlib apart from kufuli.
  private val djangoSha256 = "pbkdf2_sha256$600000$seasalt42$3vG9RU54E+2DrR6zGvo+tlqukUdyX/OQFDNj+NrxJyA="
  private val djangoSha1 = "pbkdf2_sha1$4096$seasalt42$PnErcM0s760FJwgUeRAzzV6M67s="
  // OpenBSD's bcrypt vector for the empty password.
  private val bcrypt = "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."

  test("libargon2's PHC vector verifies, below the default's cost, so the default is named for the rehash") {
    assertEquals(Password.verify(bytes("password"), got(PasswordHash.parse(reference)), Argon2Params.default),
                 PasswordCheck.Verified(Some(Argon2Params.default))
    )
  }

  test("a wrong password against libargon2's vector is Rejected") {
    assertEquals(Password.verify(bytes("passwore"), got(PasswordHash.parse(reference)), Argon2Params.default), PasswordCheck.Rejected)
  }

  test("a hash parses back equal and verifies under its own cost with no rehash, and a stronger policy is named") {
    given Random = DRBG(bytes("password vector suite"))
    val stored = Password.hash(bytes("hunter2"), light)
    assertEquals(PasswordHash.parse(stored.value), Right(stored))
    assertEquals(Password.verify(bytes("hunter2"), stored, light), PasswordCheck.Verified(None))
    val stronger = got(Argon2Params.of(Measure.Kibibyte(512), 2, 1))
    assertEquals(Password.verify(bytes("hunter2"), stored, stronger), PasswordCheck.Verified(Some(stronger)))
    assertEquals(Password.verify(bytes("hunter3"), stored, light), PasswordCheck.Rejected)
  }

  test("a stored PHC column has exactly one spelling") {
    assert(PasswordHash.parse(reference).isRight)
    assert(PasswordHash.parse(reference + "$").isLeft, "a trailing separator")
    assert(PasswordHash.parse(reference.replace("m=65536,", "m=65536,x=9,")).isLeft, "an unknown parameter")
    assert(PasswordHash.parse(reference.replace("m=65536,", "m=65536,m=8,")).isLeft, "a repeated parameter")
    assert(PasswordHash.parse(reference.replace("m=65536,t=2,p=1", "t=2,m=65536,p=1")).isLeft, "a reordered list")
    assert(PasswordHash.parse(reference.replace("m=65536", "m=065536")).isLeft, "a non-canonical decimal")
    assert(PasswordHash.parse(reference.replace("c29tZXNhbHQ", "c29tZXNhbHQ=")).isLeft, "a padded salt")
    assert(PasswordHash.parse(reference.replace("c29tZXNhbHQ", "c29tZXNhbHR")).isLeft, "a salt with bits past its last octet")
  }

  test("a stored salt under libargon2's 8-byte floor and a tag under 16 octets are refused at parse") {
    def withSalt(s: String) = reference.replace("c29tZXNhbHQ", s)
    def withTag(t: String) = reference.replace("CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", t)
    assert(PasswordHash.parse(withSalt("c29tZXNhbA")).isLeft, "7 bytes")
    assert(PasswordHash.parse(reference).isRight, "the reference's salt is 8 bytes")
    assert(PasswordHash.parse(withTag("CTFhFdXPJO1aFaMaO6Mm")).isLeft, "15 bytes")
    assert(PasswordHash.parse(withTag("CTFhFdXPJO1aFaMaO6Mm5Q")).isRight, "16 bytes")
  }

  test("Argon2 parameters are refused past each edge and admitted at it") {
    def of(kib: Int, t: Int, p: Int) = Argon2Params.of(Measure.Kibibyte(kib), t, p)
    assert(of(8, 1, 1).isRight && of(7, 1, 1).isLeft, "memory floor of 8 KiB per lane")
    assert(of(2040, 1, 255).isRight && of(2048, 1, 256).isLeft, "lanes up to 255")
    assert(of(8, 0, 1).isLeft && of(8, 1, 0).isLeft, "no passes, no lanes")
    assert(Argon2Params.of(Measure.Byte(8193), 1, 1).isLeft, "memory in whole kibibytes")
  }

  test("the cost ceilings are 4 GiB of memory and 1,024 passes") {
    assert(Argon2Params.of(Measure.Gibibyte(4), 1, 4).isRight)
    assert(Argon2Params.of(Measure.Kibibyte(4 * 1024 * 1024 + 1), 1, 4) == Left(InvalidParams))
    assert(Argon2Params.of(Measure.Mebibyte(64), 1024, 1).isRight)
    assert(Argon2Params.of(Measure.Mebibyte(64), 1025, 1) == Left(InvalidParams))
  }

  test("memory reads back in kibibytes, so one cost given in two units is one value") {
    assertEquals(Argon2Params.of(Measure.Mebibyte(64), 3, 4), Argon2Params.of(Measure.Kibibyte(65536), 3, 4))
    assertEquals(Argon2Params.of(Measure.Mebibyte(64), 3, 4), Right(Argon2Params.default))
  }

  test("no ValueCodec decodes a stored hash, since its text chooses what a verification costs") {
    assert(!typeChecks("summon[boilerplate.ValueCodec[kufuli.password.PasswordHash]]"))
    assert(typeChecks("summon[boilerplate.ValueCodec[kufuli.x509.Hostname]]"), "while a bounded wire scalar has one")
  }

  test("an imported Django hash verifies over core's PBKDF2 and names the policy, and refuses a wrong password") {
    val sha256 = got(ImportedHash.parse(djangoSha256))
    assertEquals(sha256.verify(bytes("correct horse battery staple"), light), Right(PasswordCheck.Verified(Some(light))))
    assertEquals(sha256.verify(bytes("wrong"), light), Right(PasswordCheck.Rejected))
    assertEquals(got(ImportedHash.parse(djangoSha1)).verify(bytes("correct horse battery staple"), light),
                 Right(PasswordCheck.Verified(Some(light)))
    )
  }

  test("a Django string whose digest is not its hash's length, or whose count is out of range, is MalformedHash") {
    assertEquals(ImportedHash.parse(djangoSha256.replace("pbkdf2_sha256", "pbkdf2_sha1")), Left(MalformedHash))
    assertEquals(ImportedHash.parse(djangoSha1.replace("pbkdf2_sha1", "pbkdf2_sha256")), Left(MalformedHash))
    assertEquals(ImportedHash.parse(djangoSha1.replace("$4096$", "$0$")), Left(MalformedHash))
    assertEquals(ImportedHash.parse(djangoSha1.replace("$4096$", "$10000001$")), Left(MalformedHash))
    assertEquals(ImportedHash.parse(djangoSha1.replace("$4096$", "$+4096$")), Left(MalformedHash))
  }

  test("an imported bcrypt hash verifies where bcrypt is served, and is UnsupportedHash elsewhere") {
    val imported = got(ImportedHash.parse(bcrypt))
    if TestPlatform.bcryptServed then
      assertEquals(imported.verify(bytes(""), light), Right(PasswordCheck.Verified(Some(light))))
      assertEquals(imported.verify(bytes("x"), light), Right(PasswordCheck.Rejected))
    else assertEquals(imported.verify(bytes(""), light), Left(UnsupportedHash))
  }

  test("a bcrypt cost outside 04 to 31 and a string of no known scheme are MalformedHash") {
    assertEquals(ImportedHash.parse(bcrypt.replace("$06$", "$03$")), Left(MalformedHash))
    assertEquals(ImportedHash.parse(bcrypt.replace("$06$", "$32$")), Left(MalformedHash))
    assert(ImportedHash.parse(bcrypt.replace("$06$", "$04$")).isRight && ImportedHash.parse(bcrypt.replace("$06$", "$31$")).isRight)
    assertEquals(ImportedHash.parse("$1$md5crypt$x"), Left(MalformedHash))
  }

  test("an imported hash exists only through parse") {
    val refused = typeCheckErrors("""kufuli.password.ImportedHash.BCrypt("$2a$06$x")""")
    assert(refused.exists(_.message.contains("cannot be accessed")), refused.map(_.message).mkString(" / "))
    assert(typeChecks("""kufuli.password.ImportedHash.parse("$2a$06$x")"""))
  }
end PasswordVectorSuite
