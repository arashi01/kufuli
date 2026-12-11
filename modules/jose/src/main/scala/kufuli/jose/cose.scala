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

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice

import kufuli.*

/** A COSE algorithm (RFC 9053, 9864; draft-ietf-cose-dilithium) fixes the key type it verifies
  * with.
  */
sealed abstract class CoseAlg[A <: SignatureAlgorithm](
  val id: Int,
  val scheme: Scheme[A],
  private[jose] val lift: PublicKey[A] => ImportedPublicKey)
object CoseAlg:
  private def pure[A <: SignatureAlgorithm](using d: Scheme.Default[A]): Scheme[A] = d.scheme
  case object Ed25519 extends CoseAlg[kufuli.Ed25519](-19, pure, ImportedPublicKey.Ed25519(_))
  case object EdDSA extends CoseAlg[kufuli.Ed25519](-8, pure, ImportedPublicKey.Ed25519(_))
  case object ES256 extends CoseAlg[P256](-7, Scheme.ECDSA(SHA256), ImportedPublicKey.P256(_))
  case object ES384 extends CoseAlg[P384](-35, Scheme.ECDSA(SHA384), ImportedPublicKey.P384(_))
  case object ES512 extends CoseAlg[P521](-36, Scheme.ECDSA(SHA512), ImportedPublicKey.P521(_))
  case object ES256K extends CoseAlg[Secp256k1](-47, Scheme.ECDSA(SHA256), ImportedPublicKey.Secp256k1(_))
  case object PS256 extends CoseAlg[RSA](-37, Scheme.RSAPSS(SHA256), ImportedPublicKey.RSA(_))
  case object PS384 extends CoseAlg[RSA](-38, Scheme.RSAPSS(SHA384), ImportedPublicKey.RSA(_))
  case object PS512 extends CoseAlg[RSA](-39, Scheme.RSAPSS(SHA512), ImportedPublicKey.RSA(_))
  case object RS256 extends CoseAlg[RSA](-257, Scheme.RSAPKCS1(SHA256), ImportedPublicKey.RSA(_))
  case object MLDSA44 extends CoseAlg[kufuli.MLDSA44](-48, pure, ImportedPublicKey.MLDSA44(_))
  case object MLDSA65 extends CoseAlg[kufuli.MLDSA65](-49, pure, ImportedPublicKey.MLDSA65(_))
  case object MLDSA87 extends CoseAlg[kufuli.MLDSA87](-50, pure, ImportedPublicKey.MLDSA87(_))
  given CanEqual[CoseAlg[?], CoseAlg[?]] = CanEqual.derived

  /** Every algorithm kufuli-jose names for COSE, by its COSE identifier. */
  lazy val values: List[CoseAlg[?]] =
    List(Ed25519, EdDSA, ES256, ES384, ES512, ES256K, PS256, PS384, PS512, RS256, MLDSA44, MLDSA65, MLDSA87)
  def of(id: Int): Option[CoseAlg[?]] = values.find(_.id == id)
end CoseAlg

/** COSE keys (RFC 9052 7, RFC 9053; WebAuthn credential public keys). */
object CoseKey:
  /** The key, and the octets its CBOR map occupied: WebAuthn's extension data follows the key with
    * no length prefix (WebAuthn L3 6.1), so a relying party reads on from `consumed`.
    */
  def parse(cbor: Slice[Read]): Either[InvalidKey, (key: ImportedPublicKey, consumed: Int)] =
    Cbor.first(cbor).collect { case (m: Cbor.Item.Map, n) => (m, n) }.toRight(InvalidKey.Malformed).flatMap { (entries, consumed) =>
      def int(k: Long): Option[Long] = entries.int(k)
      def bytesAt(k: Long): Option[Array[Byte]] = entries.bytes(k)
      def spki(s: Array[Byte]) = ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(s)))
      def raw(alg: kufuli.DER.Alg, at: Long) = bytesAt(at).toRight(InvalidKey.Malformed).flatMap(x => spki(kufuli.DER.spkiOf(alg, x)))
      def ec(crv: String) =
        (bytesAt(-2), bytesAt(-3)) match
          case (Some(x), Some(y)) => Spki.ec(crv, x, y).toRight(InvalidKey.Unsupported).flatMap(spki)
          case _                  => Left(InvalidKey.Malformed)
      // Each key is read by its type and curve (RFC 9053 7), through the platform's table.
      val key: Either[InvalidKey, ImportedPublicKey] = (int(1), int(-1)) match
        case (Some(1), Some(6)) => raw(kufuli.DER.Alg.Ed25519, -2) // OKP Ed25519
        case (Some(1), Some(4)) => raw(kufuli.DER.Alg.X25519, -2) // OKP X25519: an agreement key
        case (Some(2), Some(1)) => ec("P-256")
        case (Some(2), Some(2)) => ec("P-384")
        case (Some(2), Some(3)) => ec("P-521")
        case (Some(2), Some(8)) => ec("secp256k1") // RFC 8812
        case (Some(3), _)       => // RSA: -1 n, -2 e (RFC 8230)
          (bytesAt(-1), bytesAt(-2)) match
            case (Some(n), Some(e)) => ImportedPublicKey.of(ImportedPublicKey)(RSA.Components(Slice.of(n), Slice.of(e)))
            case _                  => Left(InvalidKey.Malformed)
        case (Some(7), _) => // AKP: ML-DSA-44, -65, -87 by `alg` (-48, -49, -50); -1 is the public key
          int(3) match
            case Some(-48L) => raw(kufuli.DER.Alg.MLDSA44, -1)
            case Some(-49L) => raw(kufuli.DER.Alg.MLDSA65, -1)
            case Some(-50L) => raw(kufuli.DER.Alg.MLDSA87, -1)
            case _          => Left(InvalidKey.Unsupported)
        case _ => Left(InvalidKey.Unsupported)
      key.map(k => (k, consumed))
    }
end CoseKey

/** COSE_Sign1 (RFC 9052 4.2): release manifests, SUIT, mdoc, C2PA provenance. */
object CoseSign1:
  private def sigStructure(protectedHeader: Array[Byte], payload: Slice[Read]): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Arr(
        List(Cbor.Item.Text("Signature1"),
             Cbor.Item.Bytes(protectedHeader),
             Cbor.Item.Bytes(Array.emptyByteArray),
             Cbor.Item.Bytes(payload.toArray)
        )
      )
    )
  // A time-stamp's input (C2PA 2.4 10.3.2.5.3): RFC 8152 4.4's Sig_structure under the context CounterSignature with
  // no signer header, as c2pa-rs computes it over coset's `sig_structure_data`.
  private def counterSignature(protectedHeader: Array[Byte], payload: Array[Byte]): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Arr(
        List(Cbor.Item.Text("CounterSignature"),
             Cbor.Item.Bytes(protectedHeader),
             Cbor.Item.Bytes(Array.emptyByteArray),
             Cbor.Item.Bytes(payload)
        )
      )
    )

  /** The unprotected parameters a C2PA claim generator writes once it has signed (C2PA 2.4): a v2
    * time-stamp's RFC 3161 token (`sigTst2`, 10.3.2.5.4) and the OCSP responses for its chain
    * (`rVals`, 14.5.2).
    */
  final case class Unprotected(timeStamp: Option[Bytes], ocsp: List[Bytes])

  /** A time-stamp a parsed message carries (C2PA 2.4 10.3.2.5): v2, an RFC 3161 token over the
    * signature (`sigTst2`); or v1, deprecated but still processed by a validator, a time-stamping
    * authority's whole response over the payload (`sigTst`).
    */
  enum TimeStamp derives CanEqual:
    case V2(token: Bytes)
    case V1(response: Bytes)

  private def text(key: String): Cbor.Item = Cbor.Item.Text(key)
  private def unprotectedOf(u: Unprotected, pads: List[(String, Int)]): Cbor.Item =
    Cbor.Item.Map(
      u.timeStamp.toList.map(t =>
        text("sigTst2") -> Cbor.Item.Map(
          List(text("tstTokens") -> Cbor.Item.Arr(List(Cbor.Item.Map(List(text("val") -> Cbor.Item.Bytes(t.toArray))))))
        )
      ) ++
        Option
          .when(u.ocsp.nonEmpty)(
            text("rVals") -> Cbor.Item.Map(List(text("ocspVals") -> Cbor.Item.Arr(u.ocsp.map(o => Cbor.Item.Bytes(o.toArray)))))
          )
          .toList ++
        pads.map((label, n) => text(label) -> Cbor.Item.Bytes(new Array[Byte](n)))
    )

  // C2PA 2.4 10.4.4: zero bytes under `pad`, and `pad2` where one string's length class cannot land the size, fill the
  // structure to the size reserved for it. An entry of n zero bytes takes its label's octets, the string's header (1,
  // 2, 3 or 5 octets by n) and n, so n is solved for.
  // `padded`: the structure always holds `pad`, as C2PA 10.4.2's temporary one does (a map of one pair).
  private def filled(reserved: Int, padded: Boolean, build: List[(String, Int)] => Array[Byte]): Either[ReservedTooSmall, Bytes] =
    val bare = build(Nil)
    val room = reserved - bare.length
    def header(n: Int) = if n < 24 then 1 else if n < 256 then 2 else if n < 65536 then 3 else 5
    def zeros(label: String, entry: Int): Option[Int] =
      List(1, 2, 3, 5).map(h => (h, entry - (1 + label.length) - h)).collectFirst { case (h, n) if n >= 0 && header(n) == h => n }
    val pads =
      if room == 0 && !padded then Some(Nil)
      else zeros("pad", room).map(n => List("pad" -> n)).orElse(zeros("pad", room - 6).map(n => List("pad" -> n, "pad2" -> 0)))
    pads
      .map(build)
      .filter(_.length == reserved)
      .map(a => Bytes(a))
      .toRight(ReservedTooSmall(if room < 0 && !padded then bare.length else bare.length + 5))
  end filled

  /** C2PA 2.4 10.4.2's temporary claim signature, holding `reserved` bytes before the claim can be
    * signed: an empty protected header, zero bytes under `pad` (with `pad2` beside it only at the
    * sizes one string cannot land), a nil payload and an empty signature. The smallest is 11 bytes.
    */
  def placeholder(reserved: Int): Either[ReservedTooSmall, Bytes] =
    filled(
      reserved,
      padded = true,
      pads =>
        Cbor.encode(
          Cbor.Item.Tag(
            18,
            Cbor.Item.Arr(
              List(Cbor.Item.Bytes(Array.emptyByteArray),
                   unprotectedOf(Unprotected(None, Nil), pads),
                   Cbor.nil,
                   Cbor.Item.Bytes(Array.emptyByteArray)
              )
            )
          )
        )
    )

  /** What is signed, before any key is involved. */
  final class Unsigned private[jose] (protectedHeader: Array[Byte], payload: Option[Array[Byte]], toBeSigned: Array[Byte], tagged: Boolean):
    def input: Slice[Read] = Slice.of(toBeSigned)
    def complete(signature: Bytes): Bytes = complete(signature, Unprotected(None, Nil))

    /** With C2PA's unprotected parameters: the time-stamp obtained over
      * `timeStampInput(signature)`, the OCSP responses.
      */
    def complete(signature: Bytes, unprotected: Unprotected): Bytes = Bytes(encoded(signature, unprotected, Nil))

    /** As the other `complete`, filled with zero padding to exactly `reserved` bytes (C2PA 2.4
      * 10.4.4).
      */
    def complete(signature: Bytes, unprotected: Unprotected, reserved: Int): Either[ReservedTooSmall, Bytes] =
      filled(reserved, padded = false, pads => encoded(signature, unprotected, pads))

    /** The bytes a time-stamping authority's MessageImprint hashes for a v2 time-stamp over
      * `signature` (C2PA 2.4 10.3.2.5.3): the payload is the signature as its own CBOR byte string.
      */
    def timeStampInput(signature: Bytes): Slice[Read] =
      Slice.of(counterSignature(protectedHeader, Cbor.encode(Cbor.Item.Bytes(signature.toArray))))
    private def encoded(signature: Bytes, unprotected: Unprotected, pads: List[(String, Int)]): Array[Byte] =
      val body = Cbor.Item.Arr(
        List(Cbor.Item.Bytes(protectedHeader),
             unprotectedOf(unprotected, pads),
             payload.fold(Cbor.nil)(Cbor.Item.Bytes(_)),
             Cbor.Item.Bytes(signature.toArray)
        )
      )
      Cbor.encode(if tagged then Cbor.Item.Tag(18, body) else body)
  end Unsigned

  def prepare[A <: SignatureAlgorithm](alg: CoseAlg[A], payload: Slice[Read], detached: Boolean): Unsigned =
    val protectedHeader = Cbor.encode(Cbor.Item.Map(List(Cbor.Item.Int(1) -> Cbor.Item.Int(alg.id.toLong))))
    Unsigned(protectedHeader, if detached then None else Some(payload.toArray), sigStructure(protectedHeader, payload), tagged = false)

  /** C2PA 2.4's claim signature (13.2): COSE_Sign1_Tagged, the payload detached (the claim), the
    * algorithm and the certificate chain - end-entity first, intermediates after, the trust anchor
    * left out - in the protected header under `x5chain` (label 33; one certificate as a byte
    * string, more as an array). The end-entity certificate's key must be the signer's: a verifier
    * takes the key from it.
    */
  def prepare[A <: SignatureAlgorithm](alg: CoseAlg[A], detachedPayload: Slice[Read], x5chain: List[Bytes]): Unsigned =
    require(x5chain.nonEmpty, "x5chain names at least the end-entity certificate")
    val chain = x5chain match
      case one :: Nil => Cbor.Item.Bytes(one.toArray)
      case many       => Cbor.Item.Arr(many.map(c => Cbor.Item.Bytes(c.toArray)))
    val protectedHeader = Cbor.encode(Cbor.Item.Map(List(Cbor.Item.Int(1) -> Cbor.Item.Int(alg.id.toLong), Cbor.Item.Int(33) -> chain)))
    Unsigned(protectedHeader, None, sigStructure(protectedHeader, detachedPayload), tagged = true)

  def sign[A <: SignatureAlgorithm](alg: CoseAlg[A], key: PrivateKey[A], payload: Slice[Read], detached: Boolean)(using
    s: Signing[A]): Bytes =
    val u = prepare(alg, payload, detached)
    u.complete(key.sign(u.input, alg.scheme).bytes)

  /** A parsed COSE_Sign1, tagged or not: the protected header's algorithm and certificate chain,
    * the payload (if attached), the signature; and from the unprotected header, the time-stamps,
    * the OCSP responses (`rVals`) and a certificate chain carried there (ISO 18013-5's mdoc; C2PA
    * before 2.0).
    */
  final class Message private[jose] (
    val algorithm: Int,
    val x5chain: List[Bytes],
    protectedHeader: Array[Byte],
    val payload: Option[Bytes],
    signature: Array[Byte],
    signatureField: Array[Byte],
    val timeStamps: List[TimeStamp],
    val ocsp: List[Bytes],
    val unprotectedX5chain: List[Bytes],
    val unreadable: List[Parameter]):
    /** Verify under `key`; a header `alg` other than the verifier's is refused. */
    def verify[A <: SignatureAlgorithm](alg: CoseAlg[A], key: PublicKey[A], detached: Option[Slice[Read]])(using
      s: Signing[A]): Either[Rejected, Unit] =
      if algorithm != alg.id then Left(Rejected.UntrustedAlgorithm)
      else
        detached.orElse(payload.map(_.toSlice)).toRight(Rejected.Malformed).flatMap { p =>
          key
            .verify(Slice.of(sigStructure(protectedHeader, p)), Signature.adopt[A](signature), alg.scheme)
            .left
            .map(_ => Rejected.BadSignature)
        }

    /** Verify under the key a certificate carries (`x5chain`'s end-entity, through kufuli-x509),
      * the algorithm the header names, in each pairing C2PA 2.4 13.2.1 admits: ES256, ES384 and
      * ES512 with a key on any of P-256, P-384 and P-521 (the algorithm's hash, the key's curve);
      * PS256, PS384 and PS512 with RSA; EdDSA with Ed25519. Any other pairing is
      * `KeyAlgorithmMismatch`.
      */
    def verify(key: ImportedPublicKey, detached: Option[Slice[Read]])(using
      Signing[kufuli.Ed25519],
      Signing[P256],
      Signing[P384],
      Signing[P521],
      Signing[RSA]): Either[Rejected, Unit] =
      detached.orElse(payload.map(_.toSlice)).toRight(Rejected.Malformed).flatMap { p =>
        val tbs = Slice.of(sigStructure(protectedHeader, p))
        val hash: Option[HashSpec[? <: SHA2]] = CoseAlg.of(algorithm).collect {
          case CoseAlg.ES256 => SHA256
          case CoseAlg.ES384 => SHA384
          case CoseAlg.ES512 => SHA512
        }
        val result: Option[Either[SignatureRejected.type, Unit]] = (CoseAlg.of(algorithm), key) match
          case (Some(CoseAlg.ES256 | CoseAlg.ES384 | CoseAlg.ES512), ImportedPublicKey.P256(k)) =>
            hash.map(h => k.verify(tbs, Signature.adopt(signature), Scheme.ECDSA[P256](h)))
          case (Some(CoseAlg.ES256 | CoseAlg.ES384 | CoseAlg.ES512), ImportedPublicKey.P384(k)) =>
            hash.map(h => k.verify(tbs, Signature.adopt(signature), Scheme.ECDSA[P384](h)))
          case (Some(CoseAlg.ES256 | CoseAlg.ES384 | CoseAlg.ES512), ImportedPublicKey.P521(k)) =>
            hash.map(h => k.verify(tbs, Signature.adopt(signature), Scheme.ECDSA[P521](h)))
          case (Some(a @ (CoseAlg.PS256 | CoseAlg.PS384 | CoseAlg.PS512)), ImportedPublicKey.RSA(k)) =>
            Some(k.verify(tbs, Signature.adopt(signature), a.scheme))
          case (Some(a @ (CoseAlg.EdDSA | CoseAlg.Ed25519)), ImportedPublicKey.Ed25519(k)) =>
            Some(k.verify(tbs, Signature.adopt(signature), a.scheme))
          case _ => None
        result.toRight(Rejected.KeyAlgorithmMismatch).flatMap(_.left.map(_ => Rejected.BadSignature))
      }

    /** The bytes `stamp`'s authority hashed (C2PA 2.4 10.3.2.5), under the context
      * CounterSignature: for v2 the signature field as serialized, its head included, in whichever
      * length form it came; for v1 the payload. A validator compares the token's MessageImprint
      * with their digest.
      */
    def timeStampInput(stamp: TimeStamp, detached: Option[Slice[Read]]): Either[Rejected, Slice[Read]] = stamp match
      case TimeStamp.V2(_) => Right(Slice.of(counterSignature(protectedHeader, signatureField)))
      case TimeStamp.V1(_) =>
        detached.orElse(payload.map(_.toSlice)).toRight(Rejected.Malformed).map(p => Slice.of(counterSignature(protectedHeader, p.toArray)))
  end Message

  /** An unsigned parameter of the unprotected header kufuli reads. One present but not well formed
    * is named in `Message.unreadable`, and never refuses the message, which stays verifiable: a
    * validator reports it and carries on (C2PA 2.4 15.8.1; anyone who can rewrite the asset can
    * damage what no signature covers).
    */
  enum Parameter derives CanEqual:
    /** `sigTst2`: C2PA's v2 time-stamp container. */
    case SigTst2

    /** `sigTst`: C2PA's v1 time-stamp container. */
    case SigTst

    /** `rVals`: the OCSP responses stapled to the signature. */
    case RVals

    /** `x5chain` carried unprotected (ISO 18013-5's mdoc). */
    case X5chain
  end Parameter

  // RFC 9360's x5chain: one certificate as a byte string, several as an array of them. C2PA 2.4 has validators accept
  // the integer label 33 or the string "x5chain", and take 33 where both are present.
  private def chainOf(header: Cbor.Item): Option[List[Bytes]] =
    chainIn(
      header
        .at(33)
        .orElse(header match
          case Cbor.Item.Map(es) => es.collectFirst { case (Cbor.Item.Text("x5chain"), v) => v }
          case _                 => None)
    )
  private def chainIn(value: Option[Cbor.Item]): Option[List[Bytes]] =
    value match
      case None                       => Some(Nil)
      case Some(Cbor.Item.Bytes(one)) => Some(List(Bytes(one)))
      case Some(Cbor.Item.Arr(xs))    =>
        xs.foldRight(Option(List.empty[Bytes])) {
          case (Cbor.Item.Bytes(c), acc) => acc.map(Bytes(c) :: _)
          case (_, _)                    => None
        }.filter(_.nonEmpty)
      case Some(_) => None

  private def textAt(m: Cbor.Item, key: String): Option[Cbor.Item] = m match
    case Cbor.Item.Map(es) => es.collectFirst { case (Cbor.Item.Text(`key`), v) => v }
    case _                 => None
  private def byteStrings(i: Cbor.Item): Option[List[Bytes]] = i match
    case Cbor.Item.Arr(xs) if xs.nonEmpty =>
      xs.foldRight(Option(List.empty[Bytes])) {
        case (Cbor.Item.Bytes(b), acc) => acc.map(Bytes(b) :: _)
        case (_, _)                    => None
      }
    case _ => None
  // C2PA 2.4's tstContainer: {"tstTokens": [1* {"val": bstr}]} (10.3.2.5.4).
  private def tokens(container: Cbor.Item): Option[List[Bytes]] =
    textAt(container, "tstTokens").flatMap {
      case Cbor.Item.Arr(ts) if ts.nonEmpty =>
        ts.foldRight(Option(List.empty[Bytes]))((t, acc) =>
          acc.flatMap(xs => textAt(t, "val").collect { case Cbor.Item.Bytes(b) => Bytes(b) :: xs })
        )
      case _ => None
    }

  // COSE_Sign1 (RFC 9052 4.2), its tag 18 optional: the structure that is signed, and the unprotected map's own labels
  // (an int or text, none twice: RFC 9052 3), read strictly; each unprotected value passed over as any well-formed item
  // and kept as its bytes.
  private def structure(message: Slice[Read]): Option[(Array[Byte], List[(String, Slice[Read])], Cbor.Item, Array[Byte], Array[Byte])] =
    boilerplate.Reader
      .parse(message) { r =>
        // The map's entries, each label read strictly and each value passed over and kept as its bytes; its length, as the
        // outer array's, definite or indefinite (RFC 8949 3.2.2): no signature covers either encoding.
        def unprotected(b: Int): List[(String, Slice[Read])] =
          val entries = List.newBuilder[(String, Slice[Read])]
          var keys = scala.collection.immutable.TreeSet.empty[String] // scalafix:ok DisableSyntax.var; the labels read so far, which the container's callback adds to
          Cbor.container(r, b, 5) { lb =>
            val label = Cbor.readFrom(r, lb)
            label match
              case Cbor.Item.Int(_) | Cbor.Item.Text(_) => ()
              case _                                    => r.refuse("a header label that is not an int or text")
            val key = Cbor.key(label)
            if keys.contains(key) then r.refuse("a header naming a label twice")
            keys = keys + key
            val start = r.position
            Cbor.skip(r)
            entries += (key -> message.slice(start, r.position))
          }
          entries.result()
        end unprotected
        val first = r.u8()
        val items = scala.collection.mutable.ArrayBuffer.empty[Either[List[(String, Slice[Read])], Cbor.Item]]
        // The signature field as serialized, its head to its end: a v2 time-stamp's imprint covers it so (C2PA 2.4
        // 10.3.2.5.2).
        var signatureField = Array.emptyByteArray // scalafix:ok DisableSyntax.var; the fourth item's bytes, which the container's callback sets
        Cbor.container(r, if first == 0xd2 then r.u8() else first, 4) { b =>
          if items.size >= 4 then r.refuse("not a COSE_Sign1 of four items")
          // The protected header, the payload and the signature: byte strings in either length form, as RFC 9052 9
          // binds definite lengths to the Sig_structure alone, which kufuli builds from their contents; a
          // detached payload is nil.
          val start = r.position - 1
          items += (items.size match
            case 1                => Left(unprotected(b))
            case 2 if b >> 5 != 2 => Right(Cbor.readFrom(r, b))
            case _                => Right(Cbor.Item.Bytes(Cbor.byteString(r, b))))
          if items.size == 4 then signatureField = message.slice(start, r.position).toArray
        }
        r.end()
        items.toList match
          case List(Right(Cbor.Item.Bytes(prot)), Left(entries), Right(content), Right(Cbor.Item.Bytes(sig))) =>
            (prot, entries, content, sig, signatureField)
          case _ => r.refuse("not a COSE_Sign1 of four items")
      }
      .toOption

  def parse(message: Slice[Read]): Either[Rejected, Message] =
    structure(message) match
      case Some((prot, unprotected, content, sig, sigField)) =>
        // What no signature covers is read apart: absent is empty, present and unreadable is named, and each
        // parameter kufuli reads is decoded strictly from its own bytes.
        def at(label: Cbor.Item): Option[Option[Cbor.Item]] =
          val wanted = Cbor.key(label)
          unprotected.collectFirst { case (k, bytes) if k == wanted => Cbor.decode(bytes) }
        def unsigned[A](p: Parameter, present: Option[Option[Cbor.Item]], read: Cbor.Item => Option[List[A]]): Either[Parameter, List[A]] =
          present.fold(Right(Nil))(i => i.flatMap(read).toRight(p))
        val v2 = unsigned(Parameter.SigTst2, at(Cbor.Item.Text("sigTst2")), tokens)
        val v1 = unsigned(Parameter.SigTst, at(Cbor.Item.Text("sigTst")), tokens)
        val ocsp = unsigned(Parameter.RVals, at(Cbor.Item.Text("rVals")), r => textAt(r, "ocspVals").flatMap(byteStrings))
        val unprotectedChain = at(Cbor.Item.Int(33)).orElse(at(Cbor.Item.Text("x5chain"))) match
          case None             => Right(Nil)
          case Some(None)       => Left(Parameter.X5chain)
          case Some(Some(item)) => chainIn(Some(item)).toRight(Parameter.X5chain)
        (for
          header <- Cbor.decode(Slice.of(prot))
          alg <- header.int(1)
          chain <- chainOf(header)
          payload <- content match
                       case Cbor.Item.Bytes(b)   => Some(Some(Bytes(b)))
                       case Cbor.Item.Simple(22) => Some(None)
                       case _                    => None
        yield Message(
          alg.toInt,
          chain,
          prot,
          payload,
          sig,
          sigField,
          v2.getOrElse(Nil).map(TimeStamp.V2(_)) ++ v1.getOrElse(Nil).map(TimeStamp.V1(_)),
          ocsp.getOrElse(Nil),
          unprotectedChain.getOrElse(Nil),
          List(v2, v1, ocsp, unprotectedChain).collect { case Left(p) => p }
        )).toRight(Rejected.Malformed)
      case None => Left(Rejected.Malformed)
end CoseSign1
