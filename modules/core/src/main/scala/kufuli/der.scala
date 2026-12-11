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
package kufuli

import boilerplate.Read
import boilerplate.Reader
import boilerplate.Slice

/** DER as kufuli reads and writes it. Shared code peeks an SPKI's or PKCS#8's AlgorithmIdentifier
  * to bind an import to the family its caller named, and the back end validates the whole blob.
  * boilerplate's `Reader` holds every bound - a value reads no further than the length its parent
  * claims, and a read past it ends the parse - so what is kufuli's is DER's own rule: definite
  * lengths of one to four octets in shortest form (X.690 10.1).
  */
private[kufuli] object DER:
  enum Alg derives CanEqual:
    case Ed25519, X25519, P256, P384, P521, Secp256k1, RSA, MLDSA44, MLDSA65, MLDSA87, MLKEM768, MLKEM1024

  /** What a back end's refusal of a public key means, the one rule every key door takes: a point
    * family's key is not on its curve; any other family's is malformed.
    */
  private[kufuli] def refusal(alg: Alg): InvalidKey = alg match
    case Alg.Ed25519 | Alg.X25519 | Alg.P256 | Alg.P384 | Alg.P521 | Alg.Secp256k1 => InvalidKey.NotOnCurve
    case _                                                                         => InvalidKey.Malformed

  private def hex(s: String): Array[Byte] = s.grouped(2).map(b => Integer.parseInt(b, 16).toByte).toArray
  private val oids: List[(Alg, Array[Byte], Option[Array[Byte]])] = List(
    (Alg.Ed25519, hex("2b6570"), None),
    (Alg.X25519, hex("2b656e"), None),
    (Alg.RSA, hex("2a864886f70d010101"), None),
    (Alg.MLDSA44, hex("608648016503040311"), None),
    (Alg.MLDSA65, hex("608648016503040312"), None),
    (Alg.MLDSA87, hex("608648016503040313"), None),
    (Alg.MLKEM768, hex("608648016503040402"), None),
    (Alg.MLKEM1024, hex("608648016503040403"), None),
    (Alg.P256, hex("2a8648ce3d0201"), Some(hex("2a8648ce3d030107"))),
    (Alg.P384, hex("2a8648ce3d0201"), Some(hex("2b81040022"))),
    (Alg.P521, hex("2a8648ce3d0201"), Some(hex("2b81040023"))),
    (Alg.Secp256k1, hex("2a8648ce3d0201"), Some(hex("2b8104000a")))
  )

  /** One value a `Reader` read: its tag, where its encoding starts and ends in the parse's input,
    * and a reader of its content alone.
    */
  final class Value(val tag: Int, val start: Int, val end: Int, val content: Reader[Read])

  /** The next value: its tag, then its length, definite and in shortest form, its content held to
    * that length.
    */
  def next(r: Reader[Read]): Value =
    val start = r.position
    val tag = r.u8()
    val l0 = r.u8()
    val length =
      if l0 < 0x80 then l0
      else
        val n = l0 & 0x7f
        if n == 0 || n > 4 then r.refuse("not a DER length: indefinite, or wider than four octets")
        val v = r.readBE(n)
        if v < (if n == 1 then 0x80L else 1L << (8 * (n - 1))) || v > Int.MaxValue then r.refuse("a DER length not in its shortest form")
        v.toInt
    val content = r.child(length)
    Value(tag, start, r.position, content)
  end next

  /** The next value's content, its tag `tag`. */
  def value(r: Reader[Read], tag: Int): Reader[Read] =
    val v = next(r)
    if v.tag != tag then r.refuse(s"tag $tag expected, ${v.tag} found")
    v.content

  /** An INTEGER's value (X.690 8.3): content of at least one octet, in its shortest form - no
    * leading octet that only repeats the sign (8.3.2) - each refused inside the `Reader`, so a
    * refusal is typed rather than raised from `BigInt`.
    */
  def integer(v: Value): BigInt =
    if v.tag != 0x02 then v.content.refuse("not an INTEGER")
    val octets = v.content.rest().toArray
    if octets.isEmpty then v.content.refuse("an INTEGER of no octets")
    if octets.length > 1 && ((octets(0) == 0 && (octets(1) & 0x80) == 0) || (octets(0) == -1 && (octets(1) & 0x80) != 0)) then
      v.content.refuse("an INTEGER not in its shortest form")
    BigInt(octets)

  /** The next value, an INTEGER, read as `integer` reads one. */
  def integer(r: Reader[Read]): BigInt = integer(next(r))

  /** A constructed value's children, read to its end. */
  def children(r: Reader[Read]): List[Value] = List.unfold(r)(c => Option.when(c.remaining > 0)((next(c), c)))

  /** `der` read whole by `f`: a refusal at any depth, or bytes left after it, is `Malformed`. */
  def parse[A](der: Slice[Read])(f: Reader[Read] => A): Either[InvalidKey, A] =
    Reader
      .parse(der) { r =>
        val a = f(r)
        r.end()
        a
      }
      .left
      .map(_ => InvalidKey.Malformed)

  // An AlgorithmIdentifier's family: its OID, and for an EC key the curve's OID as its parameter.
  private def algorithm(algId: Reader[Read]): Option[Alg] =
    val oid = value(algId, 0x06).rest()
    val curve = if algId.remaining > 0 then Some(next(algId)).filter(_.tag == 0x06).map(_.content.rest()) else None
    oids.collectFirst {
      case (alg, o, None) if oid.contentEquals(Slice.of(o))                                                  => alg
      case (alg, o, Some(c)) if oid.contentEquals(Slice.of(o)) && curve.exists(_.contentEquals(Slice.of(c))) => alg
    }

  // The outer SEQUENCE spans the whole slice: bytes past it would be a second encoding the peek never
  // sees while a permissive back end parses the prefix.
  def peekSpki(der: Slice[Read]): Either[InvalidKey, Alg] =
    parse(der)(r => algorithm(value(value(r, 0x30), 0x30))).flatMap(_.toRight(InvalidKey.Unsupported))
  def peekPkcs8(der: Slice[Read]): Either[InvalidKey, Alg] =
    parse(der) { r =>
      val info = value(r, 0x30)
      val _ = value(info, 0x02).rest()
      algorithm(value(info, 0x30))
    }.flatMap(_.toRight(InvalidKey.Unsupported))
  def requireSpki(der: Slice[Read], alg: Alg): Either[InvalidKey, Unit] =
    peekSpki(der).flatMap(found => if found == alg then Right(()) else Left(InvalidKey.Malformed))
  def requirePkcs8(der: Slice[Read], alg: Alg): Either[InvalidKey, Unit] =
    peekPkcs8(der).flatMap(found => if found == alg then Right(()) else Left(InvalidKey.Malformed))

  private[kufuli] def tlv(tag: Int, content: Array[Byte]): Array[Byte] =
    val n = content.length
    val header =
      if n < 0x80 then Array[Byte](tag.toByte, n.toByte)
      else if n < 0x100 then Array[Byte](tag.toByte, 0x81.toByte, n.toByte)
      else if n < 0x10000 then Array[Byte](tag.toByte, 0x82.toByte, (n >> 8).toByte, n.toByte)
      else if n < 0x1000000 then Array[Byte](tag.toByte, 0x83.toByte, (n >> 16).toByte, (n >> 8).toByte, n.toByte)
      else Array[Byte](tag.toByte, 0x84.toByte, (n >> 24).toByte, (n >> 16).toByte, (n >> 8).toByte, n.toByte)
    header ++ content

  /** `spki` with its point replaced: the same AlgorithmIdentifier around another BIT STRING. */
  def withPoint(spki: Slice[Read], point: Array[Byte]): Option[Array[Byte]] =
    parse(spki) { r =>
      val outer = value(r, 0x30)
      val algId = next(outer)
      if algId.tag != 0x30 then outer.refuse("an SPKI starts with its AlgorithmIdentifier")
      val _ = outer.rest()
      spki.slice(algId.start, algId.end).toArray
    }.toOption.map(algId => tlv(0x30, algId ++ tlv(0x03, Array[Byte](0) ++ point)))

  // The SPKI of a curve's point (RFC 5480 2): id-ecPublicKey and the curve's OID, around the point
  // as written.
  def curveSpki(alg: Alg, point: Slice[Read]): Array[Byte] =
    val (ec, curve) =
      oids.collectFirst { case (a, o, Some(c)) if a == alg => (o, c) }.getOrElse(throw IllegalArgumentException("not a curve")) // scalafix:ok
    tlv(0x30, tlv(0x30, tlv(0x06, ec) ++ tlv(0x06, curve)) ++ tlv(0x03, Array[Byte](0) ++ point.toArray))

  /** The SPKI of a family whose AlgorithmIdentifier has no parameters, around its raw public key. */
  def spkiOf(alg: Alg, raw: Array[Byte]): Array[Byte] =
    val oid = oids.collectFirst { case (a, o, None) if a == alg => o }.getOrElse(throw IllegalArgumentException("parameterised family")) // scalafix:ok
    tlv(0x30, tlv(0x30, tlv(0x06, oid)) ++ tlv(0x03, Array[Byte](0) ++ raw))

  /** A PrivateKeyInfo around a seed: RFC 8410's `CurvePrivateKey` (an OCTET STRING) for Ed25519 and
    * X25519, the seed-only form of RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA),
    * `[0] IMPLICIT OCTET STRING`.
    */
  def seedPkcs8(alg: Alg, seed: Slice[Read]): Array[Byte] =
    val oid = oids.collectFirst { case (a, o, None) if a == alg => o }.getOrElse(throw IllegalArgumentException("parameterised family")) // scalafix:ok
    val inner = alg match
      case Alg.Ed25519 | Alg.X25519 => tlv(0x04, seed.toArray)
      case _                        => tlv(0x80, seed.toArray)
    tlv(0x30, Array[Byte](0x02, 0x01, 0x00) ++ tlv(0x30, tlv(0x06, oid)) ++ tlv(0x04, inner))

  /** An RSA SubjectPublicKeyInfo from its components (RFC 8017 A.1.1): an encoding, composed here. */
  def rsaSpki(modulus: Slice[Read], exponent: Slice[Read]): Array[Byte] =
    def integer(m: Array[Byte]): Array[Byte] =
      val t = m.dropWhile(_ == 0.toByte)
      tlv(0x02, if t.isEmpty then Array[Byte](0) else if (t(0) & 0x80) != 0 then Array[Byte](0) ++ t else t)
    val oid = oids.collectFirst { case (Alg.RSA, o, None) => o }.getOrElse(Array.emptyByteArray)
    tlv(0x30,
        tlv(0x30, tlv(0x06, oid) ++ Array[Byte](0x05, 0x00)) ++ tlv(
          0x03,
          Array[Byte](0) ++ tlv(0x30, integer(modulus.toArray) ++ integer(exponent.toArray))
        )
    )

  /** The subjectPublicKey octets of an SPKI, located by walking it. */
  def spkiBits(der: Slice[Read]): Either[InvalidKey, Slice[Read]] =
    parse(der) { r =>
      val spki = value(r, 0x30)
      val _ = value(spki, 0x30).rest()
      val bits = value(spki, 0x03)
      spki.end()
      if bits.remaining < 1 || bits.u8() != 0 then bits.refuse("a BIT STRING with unused bits")
      bits.rest()
    }

  /** DER `SEQUENCE { INTEGER r, INTEGER s }` to fixed-width `r || s`, strictly: one encoding per
    * signature.
    */
  def ecdsaDerToRaw(der: Slice[Read], fieldLength: Int): Either[InvalidKey, Array[Byte]] =
    def field(raw: Array[Byte]): Either[InvalidKey, Array[Byte]] =
      val padded = raw.length > 1 && raw(0) == 0.toByte
      if raw.isEmpty || (raw(0) & 0x80) != 0 || (padded && (raw(1) & 0x80) == 0) then Left(InvalidKey.Malformed)
      else
        val mag = if padded then raw.drop(1) else raw
        if mag.length > fieldLength then Left(InvalidKey.Malformed) else Right(new Array[Byte](fieldLength - mag.length) ++ mag)
    for
      (r, s) <- parse(der) { in =>
                  val seq = value(in, 0x30)
                  val rs = (value(seq, 0x02).rest().toArray, value(seq, 0x02).rest().toArray)
                  seq.end()
                  rs
                }
      rb <- field(r)
      sb <- field(s)
    yield rb ++ sb
  end ecdsaDerToRaw

  /** Fixed-width `r || s` to DER with minimal INTEGERs. */
  def ecdsaRawToDer(raw: Array[Byte]): Array[Byte] =
    def integer(part: Array[Byte]): Array[Byte] =
      val trimmed = part.dropWhile(_ == 0.toByte)
      val body = if trimmed.isEmpty then Array[Byte](0) else if (trimmed(0) & 0x80) != 0 then Array[Byte](0) ++ trimmed else trimmed
      tlv(0x02, body)
    val half = raw.length / 2
    tlv(0x30, integer(raw.take(half)) ++ integer(raw.drop(half)))

  // RFC 7748 6.1's small-order u-coordinates; byte 31's top bit is masked (RFC 7748 5).
  private val lowOrder: List[Array[Byte]] = List(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
  ).map(hex)
  def x25519LowOrder(point: Slice[Read]): Boolean =
    point.length == 32 && lowOrder.exists(e => (0 until 31).forall(i => point(i) == e(i)) && (point(31) & 0x7f) == (e(31) & 0x7f))
end DER
