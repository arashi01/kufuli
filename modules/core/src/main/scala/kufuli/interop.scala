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

import scala.annotation.implicitNotFound

import boilerplate.Read
import boilerplate.Slice

/** RSA encryption: OAEP (RFC 8017 7.1), with MGF1 over the OAEP hash, or over another a
  * counterparty names.
  */
sealed trait RSAEncryption
object RSAEncryption:
  given canEqual: CanEqual[RSAEncryption, RSAEncryption] = CanEqual.derived
final case class OAEP(hash: HashSpec[? <: SHA2]) extends RSAEncryption
object OAEP:
  /** OAEP whose MGF1 hash is not its label hash, as a counterparty fixes it: the JDK's
    * `OAEPWithSHA-256AndMGF1Padding` is MGF1 over SHA-1.
    */
  final case class Split(hash: HashSpec[? <: SHA2], mgf1: HashSpec[?]) extends RSAEncryption

@implicitNotFound("RSA encryption is not provided by this kufuli back end")
trait RSACrypt:
  private[kufuli] def encrypt(key: PublicHandle, plaintext: Slice[Read], scheme: RSAEncryption): Array[Byte]
  private[kufuli] def decrypt(key: PrivateHandle, ciphertext: Slice[Read], scheme: RSAEncryption): Option[Array[Byte]]
object RSACrypt extends RSACryptPlatform

/** OAEP with a separately named MGF1 hash, absent where the back end takes one hash for both. */
@implicitNotFound("OAEP with a separate MGF1 hash is not provided by this kufuli back end")
trait SplitMGF1
object SplitMGF1 extends SplitMGF1Platform

/** The interop tier: what a counterparty mandates and nobody would choose - PKCS#1 v1.5 encryption
  * to its key, SHA-1 RSA signatures, OAEP over SHA-1, ECB, CBC and CFB without integrity, Triple
  * DES, MD5 - reached only by naming one of its values. None of it fits a recipe: no `AEAD`, `MAC`
  * or `KDF` instance exists for these algorithms, and every recipe fixes its own. Unauthenticated
  * decryption reports a padding failure as `codec.Malformed` and nothing more.
  */
object interop:
  /** M-Pesa Daraja's `SecurityCredential`, Airtel's `x-key`. Encryption to the counterparty's key
    * only: kufuli has no PKCS#1 v1.5 decryption, whose padding check is an oracle.
    */
  case object PKCS1v15 extends RSAEncryption

  /** OAEP over SHA-1 with MGF1 over SHA-1: the JDK's `OAEPWithSHA-1AndMGF1Padding`, which older
    * systems use.
    */
  case object OAEPSHA1 extends RSAEncryption

  /** RSA PKCS#1 v1.5 signatures over SHA-1, as tax authorities' e-invoicing systems demand. A
    * host's crypto policy may refuse it.
    */
  val SHA1withRSA: Scheme[RSA] = Scheme.RSAPKCS1SHA1

  /** A block cipher mode without integrity, by cipher, key length and mode, with PKCS#7 padding. */
  sealed abstract class BlockSpec[B <: SymmetricAlgorithm](val keyLength: Int, private[kufuli] val name: String)

  /** ECB: no IV; `encrypt(plaintext)`. */
  sealed abstract class ECBSpec[B <: SymmetricAlgorithm](length: Int, transformation: String) extends BlockSpec[B](length, transformation)

  /** CBC and CFB: the format's IV; `encrypt(iv, plaintext)`. */
  sealed abstract class IVSpec[B <: SymmetricAlgorithm](length: Int, val ivLength: Int, transformation: String)
      extends BlockSpec[B](length, transformation)

  sealed trait AES128ECB extends SymmetricAlgorithm
  case object AES128ECB extends ECBSpec[AES128ECB](16, "AES/ECB/PKCS5Padding"), AES128ECB
  sealed trait AES256ECB extends SymmetricAlgorithm
  case object AES256ECB extends ECBSpec[AES256ECB](32, "AES/ECB/PKCS5Padding"), AES256ECB
  sealed trait AES128CBC extends SymmetricAlgorithm
  case object AES128CBC extends IVSpec[AES128CBC](16, 16, "AES/CBC/PKCS5Padding"), AES128CBC
  sealed trait AES256CBC extends SymmetricAlgorithm
  case object AES256CBC extends IVSpec[AES256CBC](32, 16, "AES/CBC/PKCS5Padding"), AES256CBC
  sealed trait AES128CFB extends SymmetricAlgorithm
  case object AES128CFB extends IVSpec[AES128CFB](16, 16, "AES/CFB/PKCS5Padding"), AES128CFB
  sealed trait AES256CFB extends SymmetricAlgorithm

  /** ODK Collect's encrypted submissions. */
  case object AES256CFB extends IVSpec[AES256CFB](32, 16, "AES/CFB/PKCS5Padding"), AES256CFB
  sealed trait TDEA extends SymmetricAlgorithm

  /** Triple DES (NIST SP 800-67's TDEA) with three keys, ECB: card payloads some payment gateways
    * mandate.
    */
  case object TDEA extends ECBSpec[TDEA](24, "DESede/ECB/PKCS5Padding"), TDEA

  sealed trait MD5 extends HashAlgorithm

  /** ODK's manifest signature and phpass. */
  case object MD5 extends HashSpec[MD5](16, "MD5"), MD5

  @implicitNotFound("the interop block modes are not provided by this kufuli back end")
  trait Blocks:
    private[kufuli] def encrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Array[Byte]
    private[kufuli] def decrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Option[Array[Byte]]
  object Blocks extends BlocksPlatform

  given aes128ecb: ECBSpec[AES128ECB] = AES128ECB
  given aes256ecb: ECBSpec[AES256ECB] = AES256ECB
  given tdea: ECBSpec[TDEA] = TDEA
  given aes128cbc: IVSpec[AES128CBC] = AES128CBC
  given aes256cbc: IVSpec[AES256CBC] = AES256CBC
  given aes128cfb: IVSpec[AES128CFB] = AES128CFB
  given aes256cfb: IVSpec[AES256CFB] = AES256CFB
end interop
