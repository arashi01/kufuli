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
import kufuli.tests.Vectors.*
import kufuli.tests.support.*

// A curve's raw form, its SEC 1 point: one rule at the raw, SPKI and imported-key doors.
class PointSuite extends munit.FunSuite:

  // RFC 7468 Figure 15's P-384 key, its uncompressed point the input each door case alters.
  private val p384 = got(PublicKey.parse(P384)(SPKI(hex(rfc7468_p384_spki))))
  private val point = p384.raw.toSlice.toArray

  // Wycheproof's rows: an admitted point agrees to Wycheproof's secret on the normal row and on a compressed point (the
  // arithmetic edge rows test the platform's ECDH, not the door) and reads back from either form to the same key; a
  // refused one names its arm.
  private def classes[C <: Curve](spec: CurveSpec[C], rows: String)(using Keys[C], RawKeys[C], Agreement[C]): Unit =
    rows.split(";").nn.map(_.nn.split(":", -1).nn.map(_.nn).toList).foreach {
      case List(tc, verdict, encoded, pkcs8, shared) =>
        val read = PublicKey.parse(spec)(Raw(hex(encoded)))
        verdict match
          case "Admitted" =>
            val key = got(read)
            val uncompressed = key.raw
            val compressed = key.point(PointForm.Compressed)
            if tc == "1" || unhex(encoded).length == 1 + spec.fieldLength then
              assertEquals(got(PrivateKey.parse(spec)(PKCS8(hex(pkcs8)))).agree(key).use(hexOf), shared, s"tcId $tc agreement")
            assertEquals((uncompressed.toSlice.length, compressed.toSlice.length),
                         (1 + 2 * spec.fieldLength, 1 + spec.fieldLength),
                         s"tcId $tc"
            )
            assertEquals(PublicKey.parse(spec)(uncompressed).map(_.spki), Right(key.spki), s"tcId $tc uncompressed")
            assertEquals(PublicKey.parse(spec)(compressed).map(_.spki), Right(key.spki), s"tcId $tc compressed")
            if unhex(encoded).length == 1 + 2 * spec.fieldLength then assertEquals(hexOf(uncompressed.toSlice), encoded, s"tcId $tc")
          case "NotOnCurve" => assertEquals(read, Left(InvalidKey.NotOnCurve), s"tcId $tc")
          case _            => assertEquals(read, Left(InvalidKey.Malformed), s"tcId $tc")
        end match
      case fields => fail(s"a row of five fields: ${fields.mkString(":")}")
    }

  test("Wycheproof's P-256 point classes: each admitted point agrees and reads back from either form, each refused one names its arm") {
    classes(P256, points_p256)
  }

  test("Wycheproof's P-384 point classes: each admitted point agrees and reads back from either form, each refused one names its arm") {
    classes(P384, points_p384)
  }

  test("the point at infinity, the hybrid form and x and y without their 04 prefix are Malformed at the raw door") {
    assertEquals(PublicKey.parse(P256)(Raw(Slice.of(Array[Byte](0)))), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(P384)(Raw(Slice.of(point.updated(0, (6 | (point.last & 1)).toByte)))), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(P384)(Raw(Slice.of(point.drop(1)))), Left(InvalidKey.Malformed))
  }

  test("a point of the wrong length is Malformed at the SPKI door, as at the raw door") {
    assertEquals(PublicKey.parse(P384)(Probe.curveSpki(P384, Slice.of(point.dropRight(1)))), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(P384)(Raw(Slice.of(point.dropRight(1)))), Left(InvalidKey.Malformed))
  }

  test("the hybrid form and the point at infinity are Malformed at the SPKI door, as at the raw door") {
    val hybrid = point.updated(0, (6 | (point.last & 1)).toByte)
    assertEquals(PublicKey.parse(P384)(Probe.curveSpki(P384, Slice.of(hybrid))), Left(InvalidKey.Malformed))
    assertEquals(PublicKey.parse(P384)(Probe.curveSpki(P384, Slice.of(Array[Byte](0)))), Left(InvalidKey.Malformed))
  }

  test("a point off its curve is NotOnCurve at the raw and SPKI doors") {
    val off = point.updated(point.length - 1, (point.last ^ 1).toByte)
    assertEquals(PublicKey.parse(P384)(Raw(Slice.of(off))), Left(InvalidKey.NotOnCurve))
    assertEquals(PublicKey.parse(P384)(Probe.curveSpki(P384, Slice.of(off))), Left(InvalidKey.NotOnCurve))
  }

  test("the hybrid form and the point at infinity are Malformed at the imported-key door, as at the raw and SPKI doors") {
    val hybrid = point.updated(0, (6 | (point.last & 1)).toByte)
    assertEquals(ImportedPublicKey.parse(Probe.curveSpki(P384, Slice.of(hybrid))), Left(InvalidKey.Malformed))
    assertEquals(ImportedPublicKey.parse(Probe.curveSpki(P384, Slice.of(Array[Byte](0)))), Left(InvalidKey.Malformed))
  }

  test("a point whose x is the field's prime is NotOnCurve at the raw, SPKI and imported-key doors") {
    val prime = unhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")
    val atPrime = Array[Byte](4) ++ prime ++ point.drop(1 + prime.length)
    assertEquals(atPrime.length, point.length)
    assertEquals(PublicKey.parse(P384)(Raw(Slice.of(atPrime))), Left(InvalidKey.NotOnCurve))
    assertEquals(PublicKey.parse(P384)(Probe.curveSpki(P384, Slice.of(atPrime))), Left(InvalidKey.NotOnCurve))
    assertEquals(ImportedPublicKey.parse(Probe.curveSpki(P384, Slice.of(atPrime))), Left(InvalidKey.NotOnCurve))
  }
end PointSuite
