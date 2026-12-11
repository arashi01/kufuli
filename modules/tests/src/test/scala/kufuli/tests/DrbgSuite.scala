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

import kufuli.*
import kufuli.testkit.DRBG
import kufuli.tests.support.*

class DrbgSuite extends munit.FunSuite:

  // RFC 6979 A.1.2 runs HMAC-DRBG over SHA-256 seeded with int2octets(x) || bits2octets(h1); each try's T is one draw,
  // and the K and V it recomputes between tries are the update a draw ends with.
  private val seed = "009a4d6792295a7f730fc3f2b49cbc0f62e862272f01795edf0d54db760f156d0dac04c0322b3a204224"
  private val tries = List(
    "9305a46de7ff8eb107194debd3fd48aa20d5e7656cbe0ea69d2a8d4e7c67314a",
    "c70c78608a3b5be9289be90ef6e81a9e2c1516d5751d2f75f50033e45f73bdeb",
    "475e80e992140567fcc3a50dab90fe84bcd7bb03638e9c4656a06f37f6508a7c"
  )

  test("three draws from RFC 6979 A.1.2's seed are its three tries") {
    given Random = DRBG(hex(seed))
    assertEquals(List.fill(3)(hexOf(Random.bytes(32).toSlice)), tries)
  }

  // One generate: its second block is HMAC under the same key over its first.
  test("a draw longer than one block continues one stream under one key, with no update inside the draw") {
    given Random = DRBG(hex(seed))
    assertEquals(hexOf(Random.bytes(64).toSlice), tries.head + "68af960eedebc39dcb2c7f10e278229477f646e9ab529c853ade4c748442255c")
  }
end DrbgSuite
