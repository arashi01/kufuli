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

import java.lang.ref.Cleaner

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import boilerplate.Read
import boilerplate.Secret
import boilerplate.Slice
import boilerplate.Write

// The Native back end: aws-lc through the C shim `kufuli_awslc.c`. A key is its EVP_PKEY*, made once;
// a symmetric key is boilerplate `Secret` bytes, erased at release. Every native object - key, hasher -
// is held: freed by its last use after `destroy` or `close`, or by the Cleaner once its owner is
// collected, so no call reaches freed memory. aws-lc's free cleanses private material.

@extern
private[kufuli] object shim:
  def kufuli_random(out: Ptr[Byte], n: CSize): CInt = extern
  def kufuli_digest(alg: CInt, in: Ptr[Byte], n: CSize, out: Ptr[Byte], outLen: Ptr[CUnsignedInt]): CInt = extern
  def kufuli_hasher_new(alg: CInt): Ptr[Byte] = extern
  def kufuli_hasher_update(ctx: Ptr[Byte], in: Ptr[Byte], n: CSize): CInt = extern
  def kufuli_hasher_snapshot(ctx: Ptr[Byte], out: Ptr[Byte], outLen: Ptr[CUnsignedInt]): CInt = extern
  def kufuli_hasher_free(ctx: Ptr[Byte]): Unit = extern
  def kufuli_hmac(alg: CInt, key: Ptr[Byte], keyLen: CSize, in: Ptr[Byte], n: CSize, out: Ptr[Byte], outLen: Ptr[CUnsignedInt]): CInt =
    extern
  def kufuli_aead_seal(
    alg: CInt,
    key: Ptr[Byte],
    keyLen: CSize,
    nonce: Ptr[Byte],
    nonceLen: CSize,
    ad: Ptr[Byte],
    adLen: CSize,
    in: Ptr[Byte],
    inLen: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    max: CSize
  ): CInt = extern
  def kufuli_aead_open(
    alg: CInt,
    key: Ptr[Byte],
    keyLen: CSize,
    nonce: Ptr[Byte],
    nonceLen: CSize,
    ad: Ptr[Byte],
    adLen: CSize,
    in: Ptr[Byte],
    inLen: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    max: CSize
  ): CInt = extern
  def kufuli_keygen(kind: CInt): Ptr[Byte] = extern
  def kufuli_rsa_keygen(bits: CInt): Ptr[Byte] = extern
  def kufuli_from_spki(der: Ptr[Byte], n: CSize): Ptr[Byte] = extern
  def kufuli_from_pkcs8(der: Ptr[Byte], n: CSize): Ptr[Byte] = extern
  def kufuli_to_spki(key: Ptr[Byte], out: Ptr[Ptr[Byte]], outLen: Ptr[CSize]): CInt = extern
  def kufuli_to_pkcs8(key: Ptr[Byte], out: Ptr[Ptr[Byte]], outLen: Ptr[CSize]): CInt = extern
  def kufuli_public_of(key: Ptr[Byte]): Ptr[Byte] = extern
  def kufuli_free(p: Ptr[Byte]): Unit = extern
  def kufuli_pkey_free(key: Ptr[Byte]): Unit = extern
  def kufuli_sign(key: Ptr[Byte], md: CInt, in: Ptr[Byte], n: CSize, out: Ptr[Byte], outLen: Ptr[CSize]): CInt = extern
  def kufuli_verify(key: Ptr[Byte], md: CInt, in: Ptr[Byte], n: CSize, sig: Ptr[Byte], sigLen: CSize): CInt = extern
  def kufuli_derive(key: Ptr[Byte], peer: Ptr[Byte], out: Ptr[Byte], outLen: Ptr[CSize]): CInt = extern
  def kufuli_kem_encap(key: Ptr[Byte], ct: Ptr[Byte], ctLen: Ptr[CSize], ss: Ptr[Byte], ssLen: Ptr[CSize]): CInt = extern
  def kufuli_kem_decap(key: Ptr[Byte], ct: Ptr[Byte], ctLen: CSize, ss: Ptr[Byte], ssLen: Ptr[CSize]): CInt = extern
  def kufuli_hkdf_extract(
    md: CInt,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    ikm: Ptr[Byte],
    ikmLen: CSize,
    salt: Ptr[Byte],
    saltLen: CSize): CInt = extern
  def kufuli_hkdf_expand(md: CInt, out: Ptr[Byte], len: CSize, prk: Ptr[Byte], prkLen: CSize, info: Ptr[Byte], infoLen: CSize): CInt =
    extern
  def kufuli_pbkdf2(
    md: CInt,
    password: Ptr[Byte],
    passwordLen: CSize,
    salt: Ptr[Byte],
    saltLen: CSize,
    iterations: CUnsignedInt,
    out: Ptr[Byte],
    len: CSize): CInt =
    extern
  def kufuli_wrap(
    padded: CInt,
    kek: Ptr[Byte],
    kekLen: CSize,
    in: Ptr[Byte],
    inLen: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    max: CSize): CInt = extern
  def kufuli_unwrap(
    padded: CInt,
    kek: Ptr[Byte],
    kekLen: CSize,
    in: Ptr[Byte],
    inLen: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize],
    max: CSize): CInt = extern
  def kufuli_rsa_sign(key: Ptr[Byte], md: CInt, pss: CInt, in: Ptr[Byte], n: CSize, out: Ptr[Byte], outLen: Ptr[CSize]): CInt = extern
  def kufuli_rsa_verify(key: Ptr[Byte], md: CInt, pss: CInt, in: Ptr[Byte], n: CSize, sig: Ptr[Byte], sigLen: CSize): CInt = extern
  def kufuli_rsa_crypt(
    encrypt: CInt,
    key: Ptr[Byte],
    padding: CInt,
    md: CInt,
    mgf1: CInt,
    in: Ptr[Byte],
    n: CSize,
    out: Ptr[Byte],
    outLen: Ptr[CSize]): CInt =
    extern
end shim

private[kufuli] type PublicHandle = Ptr[Byte]
private[kufuli] type PrivateHandle = Ptr[Byte]
private[kufuli] type SecretHandle = Secret

private[kufuli] object Platform:
  private val cleaner = Cleaner.create()
  def fence(o: AnyRef): Unit = java.lang.ref.Reference.reachabilityFence(o)

  /** A native object held for its owner: freed once, by the last use after `destroy`, or by the
    * Cleaner.
    */
  def own[H](h: H, free: H => Unit): Held[H] =
    val release = Release(() => free(h))
    val held = Held(h, release)
    val _ = cleaner.register(held, release)
    held
  def holdPublic[A <: Algorithm](h: PublicHandle): PublicKey[A] = PublicKey.held(own(h, shim.kufuli_pkey_free))
  def holdPrivate[A <: Algorithm](h: PrivateHandle): PrivateKey[A] = PrivateKey.held(own(h, shim.kufuli_pkey_free))
  def holdSecret[A <: SymmetricAlgorithm](bytes: Array[Byte]): SecretKey[A] =
    SecretKey.held(own(Secret.adopt(Slice.of(bytes)), s => Secret.destroy(s)()))
  def secretLength(h: SecretHandle): Int = Secret.use(h)(_.length)
  def catalog(alg: DER.Alg): Option[Keys[?]] = alg match
    case DER.Alg.Ed25519   => Some(awslc.ed25519)
    case DER.Alg.X25519    => Some(awslc.x25519)
    case DER.Alg.P256      => Some(awslc.p256)
    case DER.Alg.P384      => Some(awslc.p384)
    case DER.Alg.P521      => Some(awslc.p521)
    case DER.Alg.MLDSA65   => Some(awslc.mldsa65)
    case DER.Alg.MLKEM768  => Some(awslc.mlkem768)
    case DER.Alg.MLKEM1024 => Some(awslc.mlkem1024)
    case DER.Alg.RSA       => Some(awslc.rsa)
    case _                 => None
end Platform

private[kufuli] object awslc:
  // A Slice reaches C as (unsafe pointer, length); an empty one as a valid pointer to nothing.
  private val empty = new Array[Byte](1)
  def ptr(s: Slice[Read]): Ptr[Byte] =
    if s.length == 0 then empty.at(0) else s.unsafePtr
  def ok(rc: CInt): Unit =
    if rc != 1 then throw IllegalStateException("aws-lc refused an operation it had accepted") // scalafix:ok DisableSyntax.throw; a back-end anomaly, raised

  /** The key's bytes for one call, never copied out of the Secret. */
  def keyed[B](key: SecretHandle)(f: (Ptr[Byte], CSize) => B): B = Secret.use(key)(k => f(ptr(k), k.length.toCSize))
  private def copyOut(p: Ptr[Byte], len: Int): Array[Byte] =
    val a = new Array[Byte](len)
    var i = 0 // scalafix:ok DisableSyntax.var; copies each encoding aws-lc writes, byte by byte from native memory
    while i < len do // scalafix:ok
      a(i) = p(i)
      i += 1
    a

  val random: Random = new Random:
    private[kufuli] def fill(dst: Slice[Write]): Unit = ok(shim.kufuli_random(ptr(dst), dst.length.toCSize))

  def hashing[D <: HashAlgorithm](alg: Int, length: Int): Hashing[D] = new Hashing[D]:
    private[kufuli] def digest(data: Slice[Read]): Array[Byte] =
      val out = new Array[Byte](length)
      val n = stackalloc[CUnsignedInt]()
      ok(shim.kufuli_digest(alg, ptr(data), data.length.toCSize, out.at(0), n))
      out
    private[kufuli] def hasher(): Hasher[D] =
      val ctx = Platform.own(made(shim.kufuli_hasher_new(alg)), shim.kufuli_hasher_free)
      new Hasher[D]:
        def update(data: Slice[Read]): Unit = ctx.use(c => ok(shim.kufuli_hasher_update(c, ptr(data), data.length.toCSize)))
        def digest: Digest[D] =
          val out = new Array[Byte](length)
          val n = stackalloc[CUnsignedInt]()
          ctx.use(c => ok(shim.kufuli_hasher_snapshot(c, out.at(0), n)))
          Digest.adopt(out)
        def close(): Unit = ctx.destroy()

  def mac[H <: HashAlgorithm](alg: Int, length: Int): MAC[H] = new MAC[H]:
    private[kufuli] def tag(key: SecretHandle, data: Slice[Read]): Array[Byte] =
      val out = new Array[Byte](length)
      val n = stackalloc[CUnsignedInt]()
      keyed(key)((k, kl) => ok(shim.kufuli_hmac(alg, k, kl, ptr(data), data.length.toCSize, out.at(0), n)))
      out

  def aead[A <: AeadAlgorithm](alg: Int): AEAD[A] = new AEAD[A]:
    private[kufuli] def encrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], plaintext: Slice[Read], dst: Slice[Write]): Unit =
      val n = stackalloc[CSize]()
      keyed(key) { (k, kl) =>
        ok(
          shim.kufuli_aead_seal(
            alg,
            k,
            kl,
            ptr(nonce),
            nonce.length.toCSize,
            ptr(aad),
            aad.length.toCSize,
            ptr(plaintext),
            plaintext.length.toCSize,
            ptr(dst),
            n,
            dst.length.toCSize
          )
        )
      }
      require((!n).toInt == dst.length, "the sealed length is the plaintext's and the tag")
    end encrypt
    private[kufuli] def decrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], ciphertext: Slice[Read]): Option[Array[Byte]] =
      val out = new Array[Byte](math.max(ciphertext.length, 1))
      val n = stackalloc[CSize]()
      val opened = keyed(key) { (k, kl) =>
        shim.kufuli_aead_open(
          alg,
          k,
          kl,
          ptr(nonce),
          nonce.length.toCSize,
          ptr(aad),
          aad.length.toCSize,
          ptr(ciphertext),
          ciphertext.length.toCSize,
          out.at(0),
          n,
          out.length.toCSize
        )
      }
      if opened == 1 then Some(out.take((!n).toInt)) else None
    end decrypt
  end aead

  private def marshal(key: Ptr[Byte], priv: Boolean): Option[Array[Byte]] =
    val out = stackalloc[Ptr[Byte]]()
    val n = stackalloc[CSize]()
    val rc = if priv then shim.kufuli_to_pkcs8(key, out, n) else shim.kufuli_to_spki(key, out, n)
    if rc != 1 then None
    else
      val a = copyOut(!out, (!n).toInt)
      shim.kufuli_free(!out)
      Some(a)
  private def parsed(k: Ptr[Byte]): Either[Refused.type, Ptr[Byte]] = if k == null then Left(Refused) else Right(k) // scalafix:ok DisableSyntax.null; aws-lc refuses with NULL

  /** An object aws-lc had every reason to make: NULL here is an allocation failure, raised. */
  private def made(p: Ptr[Byte]): Ptr[Byte] = demand(parsed(p))

  class Family[A <: Algorithm](make: Int => Ptr[Byte], val der: DER.Alg) extends Keys[A]:
    private[kufuli] def generate(bits: Int): (PublicHandle, PrivateHandle) =
      val priv = made(make(bits))
      val pub = shim.kufuli_public_of(priv)
      if pub == null then shim.kufuli_pkey_free(priv) // scalafix:ok DisableSyntax.null; aws-lc refuses with NULL
      (made(pub), priv)
    private[kufuli] def publicOf(spki: Slice[Read]): Either[Refused.type, PublicHandle] = parsed(
      shim.kufuli_from_spki(ptr(spki), spki.length.toCSize)
    )
    private[kufuli] def privateOf(pkcs8: Slice[Read]): Either[Refused.type, PrivateHandle] = parsed(
      shim.kufuli_from_pkcs8(ptr(pkcs8), pkcs8.length.toCSize)
    )
    private[kufuli] def spki(key: PublicHandle): Array[Byte] = demand(marshal(key, priv = false).toRight(()))
    private[kufuli] def pkcs8(key: PrivateHandle): Option[Array[Byte]] = marshal(key, priv = true)
  end Family
  final class RawFamily[A <: Algorithm](family: Family[A]) extends RawKeys[A]:
    private[kufuli] def publicRaw(raw: Slice[Read]): Either[Refused.type, PublicHandle] =
      family.publicOf(Slice.of(DER.spkiOf(family.der, raw.toArray)))
    private[kufuli] def raw(key: PublicHandle): Array[Byte] = demand(DER.spkiBits(Slice.of(family.spki(key)))).toArray
  def derives[A <: Algorithm]: DerivesPublic[A] = new DerivesPublic[A]:
    private[kufuli] def publicOf(key: PrivateHandle): PublicHandle = made(shim.kufuli_public_of(key))

  private def kind(k: Int)(bits: Int): Ptr[Byte] =
    val _ = bits
    shim.kufuli_keygen(k)
  val ed25519: Family[Ed25519] = Family(kind(1), DER.Alg.Ed25519)
  val x25519: Family[X25519] = Family(kind(2), DER.Alg.X25519)
  val p256: Family[P256] = Family(kind(3), DER.Alg.P256)
  val mldsa65: Family[MLDSA65] = Family(kind(4), DER.Alg.MLDSA65)
  val p384: Family[P384] = Family(kind(6), DER.Alg.P384)
  val p521: Family[P521] = Family(kind(7), DER.Alg.P521)
  val mlkem768: Family[MLKEM768] = Family(kind(10), DER.Alg.MLKEM768)
  val mlkem1024: Family[MLKEM1024] = Family(kind(11), DER.Alg.MLKEM1024)
  val rsa: Family[RSA] = Family(bits => shim.kufuli_rsa_keygen(bits), DER.Alg.RSA)

  private def mdOf(h: HashSpec[?]): Int = if h.length == 20 then 1 else h.length * 8
  def signing[A <: SignatureAlgorithm](maxSig: Int, fieldLength: Int): Signing[A] = new Signing[A]:
    private def md(scheme: Scheme[A]): Int = scheme match
      case Scheme.ECDSA(h) => mdOf(h)
      case _               => 0
    private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[A]): Array[Byte] =
      val out = new Array[Byte](maxSig)
      val n = stackalloc[CSize]()
      !n = out.length.toCSize
      ok(shim.kufuli_sign(key, md(scheme), ptr(data), data.length.toCSize, out.at(0), n))
      val sig = out.take((!n).toInt)
      if fieldLength > 0 then demand(DER.ecdsaDerToRaw(Slice.of(sig), fieldLength)) else sig
    private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[A]): Boolean =
      val sig = if fieldLength > 0 then DER.ecdsaRawToDer(signature.toArray) else signature.toArray
      // Through `ptr`: an empty signature from the wire reaches aws-lc as a valid pointer to nothing.
      shim.kufuli_verify(key, md(scheme), ptr(data), data.length.toCSize, ptr(Slice.of(sig)), sig.length.toCSize) == 1

  // An RSA signature or ciphertext is as long as the modulus, at most 16,384 bits.
  private val rsaMax = 2048
  val rsaSigning: Signing[RSA] = new Signing[RSA]:
    private def params(scheme: Scheme[RSA]): (Int, Int) = scheme match
      case Scheme.RSAPKCS1(h) => (mdOf(h), 0)
      case Scheme.RSAPSS(h)   => (mdOf(h), 1)
      case _                  => (256, 0)
    private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[RSA]): Array[Byte] =
      val (md, pss) = params(scheme)
      val out = new Array[Byte](rsaMax)
      val n = stackalloc[CSize]()
      !n = out.length.toCSize
      ok(shim.kufuli_rsa_sign(key, md, pss, ptr(data), data.length.toCSize, out.at(0), n))
      out.take((!n).toInt)
    private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[RSA]): Boolean =
      val (md, pss) = params(scheme)
      shim.kufuli_rsa_verify(key, md, pss, ptr(data), data.length.toCSize, ptr(signature), signature.length.toCSize) == 1
  val rsaCrypt: RSACrypt = new RSACrypt:
    // padding 4 is RSA_PKCS1_OAEP_PADDING
    private def params(scheme: RSAEncryption): (Int, Int, Int) = scheme match
      case OAEP(h) => (4, mdOf(h), mdOf(h))
    private def run(encrypt: Int, key: Ptr[Byte], scheme: RSAEncryption, in: Slice[Read]): Option[Array[Byte]] =
      val (pad, md, mgf) = params(scheme)
      val out = new Array[Byte](rsaMax)
      val n = stackalloc[CSize]()
      !n = out.length.toCSize
      if shim.kufuli_rsa_crypt(encrypt, key, pad, md, mgf, ptr(in), in.length.toCSize, out.at(0), n) == 1 then Some(out.take((!n).toInt))
      else None
    private[kufuli] def encrypt(key: PublicHandle, plaintext: Slice[Read], scheme: RSAEncryption): Array[Byte] =
      demand(run(1, key, scheme, plaintext).toRight(()))
    private[kufuli] def decrypt(key: PrivateHandle, ciphertext: Slice[Read], scheme: RSAEncryption): Option[Array[Byte]] =
      run(0, key, scheme, ciphertext)

  def agreement[A <: AgreementAlgorithm](length: Int): Agreement[A] = new Agreement[A]:
    private[kufuli] def agree(key: PrivateHandle, peer: PublicHandle): Array[Byte] =
      val out = new Array[Byte](length)
      val n = stackalloc[CSize]()
      !n = length.toCSize
      ok(shim.kufuli_derive(key, peer, out.at(0), n))
      out.take((!n).toInt)

  def kem[K <: KemAlgorithm](ciphertextLength: Int): KEM[K] = new KEM[K]:
    private[kufuli] def encapsulate(key: PublicHandle): (Array[Byte], Array[Byte]) =
      val ct = new Array[Byte](ciphertextLength)
      val ss = new Array[Byte](32)
      val ctLen = stackalloc[CSize]()
      val ssLen = stackalloc[CSize]()
      !ctLen = ct.length.toCSize
      !ssLen = ss.length.toCSize
      ok(shim.kufuli_kem_encap(key, ct.at(0), ctLen, ss.at(0), ssLen))
      (ss, ct)
    private[kufuli] def decapsulate(key: PrivateHandle, ciphertext: Slice[Read]): Array[Byte] =
      val ss = new Array[Byte](32)
      val ssLen = stackalloc[CSize]()
      !ssLen = ss.length.toCSize
      ok(shim.kufuli_kem_decap(key, ptr(ciphertext), ciphertext.length.toCSize, ss.at(0), ssLen))
      ss

  val kdf: KDF = new KDF:
    private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte] =
      val out = new Array[Byte](hash.length)
      val n = stackalloc[CSize]()
      ok(shim.kufuli_hkdf_extract(mdOf(hash), out.at(0), n, ptr(ikm), ikm.length.toCSize, ptr(salt), salt.length.toCSize))
      out
    private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte] =
      val out = new Array[Byte](length)
      ok(shim.kufuli_hkdf_expand(mdOf(hash), out.at(0), length.toCSize, ptr(prk), prk.length.toCSize, ptr(info), info.length.toCSize))
      out
    private[kufuli] def pbkdf2(
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      length: Int): Array[Byte] =
      val out = new Array[Byte](length)
      ok(
        shim.kufuli_pbkdf2(mdOf(hash),
                           ptr(password),
                           password.length.toCSize,
                           ptr(salt),
                           salt.length.toCSize,
                           iterations.toUInt,
                           out.at(0),
                           length.toCSize
        )
      )
      out
    end pbkdf2

  def wrap[W <: WrapAlgorithm](padded: Int): Wrap[W] = new Wrap[W]:
    private[kufuli] def wrap(kek: SecretHandle, target: Slice[Read]): Array[Byte] =
      val out = new Array[Byte](target.length + 16)
      val n = stackalloc[CSize]()
      keyed(kek)((k, kl) => ok(shim.kufuli_wrap(padded, k, kl, ptr(target), target.length.toCSize, out.at(0), n, out.length.toCSize)))
      out.take((!n).toInt)
    private[kufuli] def wrapKey(kek: SecretHandle, target: SecretHandle): Array[Byte] = Secret.use(target)(t => wrap(kek, t))
    private[kufuli] def unwrap(kek: SecretHandle, wrapped: Slice[Read]): Option[Array[Byte]] =
      val out = new Array[Byte](math.max(wrapped.length, 1))
      val n = stackalloc[CSize]()
      if keyed(kek)((k, kl) =>
          shim.kufuli_unwrap(padded, k, kl, ptr(wrapped), wrapped.length.toCSize, out.at(0), n, out.length.toCSize)
        ) == 1
      then Some(out.take((!n).toInt))
      else
        Slice.of(out).wipe()
        None
end awslc

// ---- the Scala Native capability table --------------------------------------------------------
private[kufuli] trait RandomPlatform:
  given random: Random = awslc.random
private[kufuli] trait HashingPlatform:
  given sha1: Hashing[SHA1] = awslc.hashing(1, 20)
  given sha256: Hashing[SHA256] = awslc.hashing(256, 32)
  given sha384: Hashing[SHA384] = awslc.hashing(384, 48)
  given sha512: Hashing[SHA512] = awslc.hashing(512, 64)
  given sha3_256: Hashing[SHA3_256] = awslc.hashing(3256, 32)
private[kufuli] trait MacPlatform:
  given hmacSha1: MAC[SHA1] = awslc.mac(1, 20)
  given hmacSha256: MAC[SHA256] = awslc.mac(256, 32)
  given hmacSha384: MAC[SHA384] = awslc.mac(384, 48)
  given hmacSha512: MAC[SHA512] = awslc.mac(512, 64)
private[kufuli] trait AeadPlatform:
  given aes128gcm: AEAD[AES128GCM] = awslc.aead(1)
  given aes256gcm: AEAD[AES256GCM] = awslc.aead(2)
  given chacha: AEAD[ChaCha20Poly1305] = awslc.aead(3)
  given xchacha: AEAD[XChaCha20Poly1305] = awslc.aead(4)
  given gcmSiv: AEAD[AES256GCMSIV] = awslc.aead(5)
private[kufuli] trait KeysPlatform:
  given ed25519: Keys[Ed25519] = awslc.ed25519
  given x25519: Keys[X25519] = awslc.x25519
  given p256: Keys[P256] = awslc.p256
  given p384: Keys[P384] = awslc.p384
  given p521: Keys[P521] = awslc.p521
  given mldsa65: Keys[MLDSA65] = awslc.mldsa65
  given mlkem768: Keys[MLKEM768] = awslc.mlkem768
  given mlkem1024: Keys[MLKEM1024] = awslc.mlkem1024
  given rsa: Keys[RSA] = awslc.rsa
private[kufuli] trait RawKeysPlatform:
  given ed25519Raw: RawKeys[Ed25519] = awslc.RawFamily(awslc.ed25519)
  given x25519Raw: RawKeys[X25519] = awslc.RawFamily(awslc.x25519)
  given mldsa65Raw: RawKeys[MLDSA65] = awslc.RawFamily(awslc.mldsa65)
  given mlkem768Raw: RawKeys[MLKEM768] = awslc.RawFamily(awslc.mlkem768)
  given mlkem1024Raw: RawKeys[MLKEM1024] = awslc.RawFamily(awslc.mlkem1024)
private[kufuli] trait DerivesPublicPlatform:
  given ed25519Public: DerivesPublic[Ed25519] = awslc.derives
  given x25519Public: DerivesPublic[X25519] = awslc.derives
  given p256Public: DerivesPublic[P256] = awslc.derives
  given p384Public: DerivesPublic[P384] = awslc.derives
  given p521Public: DerivesPublic[P521] = awslc.derives
  given mldsa65Public: DerivesPublic[MLDSA65] = awslc.derives
  given mlkem768Public: DerivesPublic[MLKEM768] = awslc.derives
  given mlkem1024Public: DerivesPublic[MLKEM1024] = awslc.derives
  given rsaPublic: DerivesPublic[RSA] = awslc.derives
private[kufuli] trait SigningPlatform:
  given ed25519Signing: Signing[Ed25519] = awslc.signing(64, 0)
  given p256Signing: Signing[P256] = awslc.signing(80, 32)
  given p384Signing: Signing[P384] = awslc.signing(112, 48)
  given p521Signing: Signing[P521] = awslc.signing(144, 66)
  given mldsa65Signing: Signing[MLDSA65] = awslc.signing(3309, 0)
  given rsaSigning: Signing[RSA] = awslc.rsaSigning
private[kufuli] trait AgreementPlatform:
  given x25519Agreement: Agreement[X25519] = awslc.agreement(32)
  given p256Agreement: Agreement[P256] = awslc.agreement(32)
  given p384Agreement: Agreement[P384] = awslc.agreement(48)
  given p521Agreement: Agreement[P521] = awslc.agreement(66)
private[kufuli] trait KemPlatform:
  given mlkem768Kem: KEM[MLKEM768] = awslc.kem(1088)
  given mlkem1024Kem: KEM[MLKEM1024] = awslc.kem(1568)
private[kufuli] trait KdfPlatform:
  given kdf: KDF = awslc.kdf
private[kufuli] trait WrapPlatform:
  given aes256kwp: Wrap[AES256KWP] = awslc.wrap(1)
  given aes128kwp: Wrap[AES128KWP] = awslc.wrap(1)
  given aes256kw: Wrap[AES256KW] = awslc.wrap(0)
  given aes128kw: Wrap[AES128KW] = awslc.wrap(0)
private[kufuli] trait RSACryptPlatform:
  given rsaCrypt: RSACrypt = awslc.rsaCrypt
