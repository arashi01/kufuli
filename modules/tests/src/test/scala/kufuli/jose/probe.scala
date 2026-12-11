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
package kufuli.jose

import boilerplate.Slice

import kufuli.*

/** Messages the jose suites build by hand: an RFC's example from its parts, and a root no signer
  * would make.
  */
object JoseProbe:
  private def text(t: String): Cbor.Item = Cbor.Item.Bytes(t.getBytes("UTF-8").nn)

  /** RFC 9052 C.1.2's COSE_Sign, tagged 98, from its parts: two signers, each kid unprotected. */
  def multipleSigners(prot1: Array[Byte], sig1: Array[Byte], prot2: Array[Byte], sig2: Array[Byte]): Array[Byte] =
    def signer(prot: Array[Byte], kid: String, sig: Array[Byte]) =
      Cbor.Item.Arr(List(Cbor.Item.Bytes(prot), Cbor.Item.Map(List(Cbor.Item.Int(4) -> text(kid))), Cbor.Item.Bytes(sig)))
    Cbor.encode(
      Cbor.Item.Tag(
        98,
        Cbor.Item.Arr(
          List(
            Cbor.Item.Bytes(Array.emptyByteArray),
            Cbor.Item.Map(Nil),
            text("This is the content."),
            Cbor.Item.Arr(List(signer(prot1, "11", sig1), signer(prot2, "bilbo.baggins@hobbiton.example", sig2)))
          )
        )
      )
    )
  end multipleSigners

  /** Whether kufuli's CBOR reader reads `bytes` as one item. */
  def decodes(bytes: Array[Byte]): Boolean = Cbor.decode(Slice.of(bytes)).isDefined

  /** `t` as kufuli's CBOR writer encodes text. */
  def encodeText(t: String): Array[Byte] = Cbor.encode(Cbor.Item.Text(t))

  /** An EC key's SubjectPublicKeyInfo from its coordinates, as a COSE or JWK key carries them. */
  def ecSpki(curve: String, x: Array[Byte], y: Array[Byte]): Array[Byte] = Spki.ec(curve, x, y).getOrElse(Array.emptyByteArray)

  /** A root naming one key under COSE algorithm `alg`, its one signature empty. */
  def rootNaming(alg: Int, spki: Array[Byte])(using Hashing[SHA256]): Array[Byte] =
    val id = SHA256.digest(Slice.of(spki)).toSlice.toArray
    val body = Cbor.encode(
      Cbor.Item.Map(
        List(
          Cbor.Item.Int(1) -> Cbor.Item.Text("root"),
          Cbor.Item.Int(2) -> Cbor.Item.Int(1),
          Cbor.Item.Int(3) -> Cbor.Item.Int(2_000_000_000L),
          Cbor.Item.Int(4) -> Cbor.Item.Arr(List(Cbor.Item.Arr(List(Cbor.Item.Int(alg.toLong), Cbor.Item.Bytes(spki))))),
          Cbor.Item.Int(5) -> Cbor.Item.Map(
            List(Cbor.Item.Text("root") -> Cbor.Item.Arr(List(Cbor.Item.Arr(List(Cbor.Item.Bytes(id))), Cbor.Item.Int(1))))
          )
        )
      )
    )
    val prot = Cbor.encode(Cbor.Item.Map(List(Cbor.Item.Int(1) -> Cbor.Item.Int(alg.toLong), Cbor.Item.Int(4) -> Cbor.Item.Bytes(id))))
    Cbor.encode(
      Cbor.Item.Tag(
        98,
        Cbor.Item.Arr(
          List(
            Cbor.Item.Bytes(Array.emptyByteArray),
            Cbor.Item.Map(Nil),
            Cbor.Item.Bytes(body),
            Cbor.Item.Arr(List(Cbor.Item.Arr(List(Cbor.Item.Bytes(prot), Cbor.Item.Map(Nil), Cbor.Item.Bytes(Array.emptyByteArray)))))
          )
        )
      )
    )
  end rootNaming
end JoseProbe
