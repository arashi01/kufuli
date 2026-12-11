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

import scala.util.Try

import boilerplate.Slice

import kufuli.*
import kufuli.testkit.DRBG
import kufuli.tests.support.*
import kufuli.tests.wycheproof.*

/** XChaCha20-Poly1305, which aws-lc alone serves, against Wycheproof both ways. */
class MisuseResistantSuite extends munit.FunSuite:
  test("XChaCha20-Poly1305 seals to and opens Wycheproof's vectors") {
    WycheproofRuns.sealsAndOpens(Xchacha20Poly1305TestJson.json, XChaCha20Poly1305)
  }

  test("a segment stream refuses an XChaCha20-Poly1305 key at the sealer and the opener: STREAM's nonce is 96 bits") {
    given Random = DRBG(bytes("xchacha segments"))
    val key = XChaCha20Poly1305.generate()
    assert(Try(Segments.sealer(key, bytes("id"))).isFailure)
    assert(Try(Segments.opener(key, Slice.of(new Array[Byte](Segments.headerLength)), bytes("id"))).isFailure)
  }
