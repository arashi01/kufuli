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

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Secret
import boilerplate.Slice

/** A curve point's SEC 1 form (2.3.3): uncompressed (04, x, y) or compressed (02 or 03 by y's
  * parity, then x).
  */
enum PointForm derives CanEqual:
  case Uncompressed, Compressed

// The format is in the type, never the name: a door is `parse`, overloaded on the owned format type it
// is handed. Construction is the caller's claim about bytes in hand, not a validation; the door parses.

/** Bare public-key octets (RFC 8032, RFC 7748, FIPS 203, FIPS 204). */
opaque type Raw = Bytes
object Raw:
  def apply(bytes: Slice[Read]): Raw = Bytes(bytes)
  private[kufuli] def adopt(a: Array[Byte]): Raw = Bytes(a)
  extension (r: Raw)
    def bytes: Bytes = r
    def toSlice: Slice[Read] = Bytes.toSlice(r)
  given canEqual: CanEqual[Raw, Raw] = CanEqual.derived

/** A SubjectPublicKeyInfo (RFC 5280 4.1.2.7) DER document. Equal by content: two keys are the same
  * key exactly when their SPKIs are.
  */
opaque type SPKI = Bytes
object SPKI:
  def apply(bytes: Slice[Read]): SPKI = Bytes(bytes)
  private[kufuli] def adopt(a: Array[Byte]): SPKI = Bytes(a)
  extension (d: SPKI)
    def bytes: Bytes = d
    def toSlice: Slice[Read] = Bytes.toSlice(d)
  given canEqual: CanEqual[SPKI, SPKI] = CanEqual.derived

/** A PrivateKeyInfo (RFC 5958) DER document: plaintext private-key material, owned and erasable. */
opaque type PKCS8 = Secret
object PKCS8:
  def apply(bytes: Slice[Read]): PKCS8 = Secret.of(bytes)
  private[kufuli] def adopt(a: Array[Byte]): PKCS8 = Secret.adopt(Slice.of(a))
  extension (d: PKCS8)
    /** Borrows the document for `f`; the view is valid for that call. */
    def use[B](f: Slice[Read] => B): B = Secret.use(d)(f)

    /** Erases the document once it is imported or written out. */
    def wipe(): Unit = Secret.destroy(d)()

/** A public key whose family the encoding names: the configuration, JWKS and certificate paths. One
  * arm per family kufuli knows and no KEM arm. An arm whose family this platform lacks is
  * `InvalidKey.Unsupported` at the door: the family is data here, so its absence is a refusal of a
  * well-formed input rather than a compile error.
  */
enum ImportedPublicKey:
  case Ed25519(key: PublicKey[kufuli.Ed25519])
  case X25519(key: PublicKey[kufuli.X25519])
  case P256(key: PublicKey[kufuli.P256])
  case P384(key: PublicKey[kufuli.P384])
  case P521(key: PublicKey[kufuli.P521])
  case Secp256k1(key: PublicKey[kufuli.Secp256k1])
  case MLDSA44(key: PublicKey[kufuli.MLDSA44])
  case MLDSA65(key: PublicKey[kufuli.MLDSA65])
  case MLDSA87(key: PublicKey[kufuli.MLDSA87])
  case RSA(key: PublicKey[kufuli.RSA])

object ImportedPublicKey:
  private[kufuli] def arm(alg: DER.Alg, h: PublicHandle): Option[ImportedPublicKey] = alg match
    case DER.Alg.Ed25519                      => Some(Ed25519(Platform.holdPublic(h)))
    case DER.Alg.X25519                       => Some(X25519(Platform.holdPublic(h)))
    case DER.Alg.P256                         => Some(P256(Platform.holdPublic(h)))
    case DER.Alg.P384                         => Some(P384(Platform.holdPublic(h)))
    case DER.Alg.P521                         => Some(P521(Platform.holdPublic(h)))
    case DER.Alg.Secp256k1                    => Some(Secp256k1(Platform.holdPublic(h)))
    case DER.Alg.MLDSA44                      => Some(MLDSA44(Platform.holdPublic(h)))
    case DER.Alg.MLDSA65                      => Some(MLDSA65(Platform.holdPublic(h)))
    case DER.Alg.MLDSA87                      => Some(MLDSA87(Platform.holdPublic(h)))
    case DER.Alg.RSA                          => Some(RSA(Platform.holdPublic(h)))
    case DER.Alg.MLKEM768 | DER.Alg.MLKEM1024 => None

  extension (k: ImportedPublicKey)
    /** The key's SubjectPublicKeyInfo, through the platform's own table for its family. */
    def spki: SPKI =
      def of[A <: Algorithm](key: PublicKey[A], alg: DER.Alg): SPKI =
        SPKI.adopt(key.use(h => demand(Platform.catalog(alg).toRight(())).spki(h)))
      k match
        case Ed25519(key)   => of(key, DER.Alg.Ed25519)
        case X25519(key)    => of(key, DER.Alg.X25519)
        case P256(key)      => of(key, DER.Alg.P256)
        case P384(key)      => of(key, DER.Alg.P384)
        case P521(key)      => of(key, DER.Alg.P521)
        case Secp256k1(key) => of(key, DER.Alg.Secp256k1)
        case MLDSA44(key)   => of(key, DER.Alg.MLDSA44)
        case MLDSA65(key)   => of(key, DER.Alg.MLDSA65)
        case MLDSA87(key)   => of(key, DER.Alg.MLDSA87)
        case RSA(key)       => of(key, DER.Alg.RSA)
  end extension

  extension (door: ImportedPublicKey.type)
    /** An RSA key from its components (a JWK's or a COSE key's `n` and `e`), the 2048-bit floor
      * applied.
      */
    def of(components: kufuli.RSA.Components): Either[InvalidKey, ImportedPublicKey] =
      kufuli.RSA.spkiOf(components).flatMap(spki => ImportedPublicKey.parse(ImportedPublicKey)(SPKI(Slice.of(spki))))

    /** A SubjectPublicKeyInfo of a family the blob names, held to the family's raw-form check, as
      * the family's own door holds it.
      */
    def parse(der: SPKI): Either[InvalidKey, ImportedPublicKey] =
      for
        alg <- DER.peekSpki(der.toSlice)
        // Refused before a back end makes a key object kufuli would not hold.
        _ <- if alg == DER.Alg.MLKEM768 || alg == DER.Alg.MLKEM1024 then Left(InvalidKey.Unsupported) else Right(())
        keys <- Platform.catalog(alg).toRight(InvalidKey.Unsupported)
        _ <- DER.spkiBits(der.toSlice).flatMap(KeyType.of(alg).rawCheck)
        h <- keys.publicOf(der.toSlice).left.map(_ => DER.refusal(alg))
        found <- arm(alg, h).toRight(InvalidKey.Unsupported)
      yield found
  end extension
end ImportedPublicKey
