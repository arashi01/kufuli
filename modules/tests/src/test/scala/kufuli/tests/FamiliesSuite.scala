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

import boilerplate.Slice

import kufuli.*

class FamiliesSuite extends munit.FunSuite:
  test("every family kufuli knows is served here or declared absent, and a served one's keys round-trip its own doors") {
    val walked = Probe.walk()
    assertEquals(walked.size, 12, "the walk covers every family kufuli knows")
    walked.foreach { (family, catalogued, held) =>
      if catalogued then assert(held, s"$family: a generated key's SPKI and PKCS#8 name it, and its doors take it back to its own arm")
      else assert(TestPlatform.absentFamilies.contains(family), s"$family is absent here, and this platform's table does not declare it")
    }
    assertEquals(walked.filterNot(_._2).map(_._1).toSet, TestPlatform.absentFamilies, "every family declared absent is absent")
  }

  test("a well-formed SPKI naming an algorithm outside every family kufuli knows is Unsupported") {
    // A DSA SubjectPublicKeyInfo (OID 1.2.840.10040.4.1) over a 13-byte key.
    val dsa = Array[Byte](0x30, 0x1b, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86.toByte, 0x48, 0xce.toByte, 0x38, 0x04, 0x01, 0x03, 0x0e, 0x00) ++
      Array.fill[Byte](13)(1)
    assertEquals(ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(dsa))).map(_ => ()), Left(InvalidKey.Unsupported))
  }
end FamiliesSuite
