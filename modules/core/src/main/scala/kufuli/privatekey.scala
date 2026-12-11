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

import scala.annotation.targetName

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

/** A private key of algorithm `A`: the back end's key object, destroyable. */
opaque type PrivateKey[A <: Algorithm] = Held[PrivateHandle]
object PrivateKey:
  private[kufuli] def held[A <: Algorithm](h: Held[PrivateHandle]): PrivateKey[A] = h
  extension [A <: Algorithm](k: PrivateKey[A])
    private[kufuli] def use[B](f: PrivateHandle => B): B = k.use(f)

    /** Refuses every later use; the back end frees the key once no use is in flight. */
    def destroy(): Unit = k.destroy()

    /** The key's PrivateKeyInfo; refused where the key is held where its material cannot leave. */
    def pkcs8(using keys: Keys[A]): Either[KeyNotExportable.type, PKCS8] =
      k.use(keys.pkcs8).map(PKCS8.adopt).toRight(KeyNotExportable)

    /** The matching public key, where the back end derives it. */
    def publicKey()(using d: DerivesPublic[A]): PublicKey[A] = Platform.holdPublic(k.use(d.publicOf))
  end extension

  extension [A <: SignatureAlgorithm](k: PrivateKey[A])
    def sign(data: Slice[Read])(using s: Signing[A], d: Scheme.Default[A]): Signature[A] = k.sign(data, d.scheme)
    def sign(data: Slice[Read], scheme: Scheme[A])(using s: Signing[A]): Signature[A] =
      Signature.adopt(k.use(h => s.sign(h, data, scheme)))

    /** A prepared signer for many messages under this key and scheme. */
    def signer()(using s: Signing[A], d: Scheme.Default[A]): Signer[A] = Signer(k, d.scheme)
    def signer(scheme: Scheme[A])(using s: Signing[A]): Signer[A] = Signer(k, scheme)

  extension (k: PrivateKey[RSA])
    /** OAEP decryption; a failure says nothing more, and no PKCS#1 v1.5 decryption exists. */
    def decrypt(ciphertext: Slice[Read], scheme: OAEP | interop.OAEPSHA1.type)(using c: RSACrypt): Either[AuthFailed.type, Slice[Write]] =
      k.use(h => c.decrypt(h, ciphertext, scheme)).map(Slice.of(_)).toRight(AuthFailed)
    @targetName("decryptSplit")
    def decrypt(ciphertext: Slice[Read], scheme: OAEP.Split)(using c: RSACrypt)(using SplitMGF1): Either[AuthFailed.type, Slice[Write]] =
      k.use(h => c.decrypt(h, ciphertext, scheme)).map(Slice.of(_)).toRight(AuthFailed)

  extension [A <: AgreementAlgorithm](k: PrivateKey[A])
    def agree(peer: PublicKey[A])(using a: Agreement[A]): SharedSecret =
      SharedSecret.adopt(k.use(h => peer.use(p => a.agree(h, p))))

  extension [K <: KemAlgorithm](k: PrivateKey[K])
    /** Total: FIPS 203's implicit rejection returns a pseudorandom secret for a forged ciphertext. */
    def decapsulate(ciphertext: KemCiphertext[K])(using kem: KEM[K]): SharedSecret =
      SharedSecret.adopt(k.use(h => kem.decapsulate(h, ciphertext.bytes.toSlice)))

  extension (door: PrivateKey.type)
    /** A PrivateKeyInfo of a family the protocol fixes. */
    def parse[A <: Algorithm](alg: KeyType[A])(der: PKCS8)(using keys: Keys[A]): Either[InvalidKey, PrivateKey[A]] =
      der
        .use(v =>
          DER.requirePkcs8(v, alg.oid).flatMap(_ => alg.privateCheck(v)).flatMap(_ => keys.privateOf(v).left.map(_ => InvalidKey.Malformed))
        )
        .map(Platform.holdPrivate)

    /** The key a seed determines: a test's seeded key, HPKE's DeriveKeyPair, a key hierarchy, a
      * KAT.
      */
    def of[A <: Algorithm](alg: KeyType[A])(
      seed: Slice[Read])(using keys: Keys[A], s: KeyType.Seeded[A]): Either[InvalidKey, PrivateKey[A]] =
      if seed.length != s.length then Left(InvalidKey.WrongLength(s.length, seed.length))
      else
        val der = DER.seedPkcs8(alg.oid, seed)
        try keys.privateOf(Slice.of(der)).left.map(_ => InvalidKey.Malformed).map(Platform.holdPrivate)
        finally Slice.of(der).wipe()
  end extension
end PrivateKey

final case class KeyPair[A <: Algorithm](publicKey: PublicKey[A], privateKey: PrivateKey[A])

object KeyPair:
  // The pair a back end's generator made, held: the one adoption for the direct and effect tiers.
  private[kufuli] def held[A <: Algorithm](handles: (PublicHandle, PrivateHandle)): KeyPair[A] =
    KeyPair(Platform.holdPublic(handles(0)), Platform.holdPrivate(handles(1)))

/** A prepared signer: many messages under one key and scheme. */
final class Signer[A <: SignatureAlgorithm] private[kufuli] (key: PrivateKey[A], scheme: Scheme[A])(using s: Signing[A]):
  def sign(data: Slice[Read]): Signature[A] = key.sign(data, scheme)
