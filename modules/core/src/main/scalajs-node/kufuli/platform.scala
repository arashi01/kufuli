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

import scala.scalajs.js
import scala.scalajs.js.annotation.JSImport
import scala.scalajs.js.typedarray.Int8Array
import scala.scalajs.js.typedarray.Uint8Array
import scala.scalajs.js.typedarray.byteArray2Int8Array

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write
import boilerplate.nullable.*

// The Node back end: node:crypto on Node 24.7 and later. A key is its `KeyObject`, made once at import
// or generation, a symmetric key included (`createSecretKey`), and Node derives a public key from a
// private one (`createPublicKey`).

@js.native @JSImport("node:crypto", JSImport.Namespace)
private[kufuli] object nodeCrypto extends js.Object

private[kufuli] type PublicHandle = js.Dynamic
private[kufuli] type PrivateHandle = js.Dynamic
private[kufuli] type SecretHandle = js.Dynamic

/** No page sealer off Scala Native, so no context to hand over. */
private[kufuli] type PageHandle = Nothing

private[kufuli] object Platform:
  // Nothing a KeyObject holds is freed under a use: the JavaScript collector owns it, and a KeyObject has
  // no destroy, so `destroy` drops kufuli's reference and refuses later uses.
  def fence(o: AnyRef): Unit =
    val _ = o
  def holdPublic[A <: Algorithm](h: PublicHandle): PublicKey[A] = PublicKey.held(Held(h, Release(() => ())))
  def holdPrivate[A <: Algorithm](h: PrivateHandle): PrivateKey[A] = PrivateKey.held(Held(h, Release(() => ())))
  def holdSecret[A <: SymmetricAlgorithm](bytes: Array[Byte]): SecretKey[A] =
    val staged = byteArray2Int8Array(bytes)
    val key = node.c.createSecretKey(staged)
    Slice.of(bytes).wipe()
    node.zero(staged)
    SecretKey.held(Held(key, Release(() => ())))
  def secretLength(h: SecretHandle): Int = h.symmetricKeySize.asInstanceOf[Int] // scalafix:ok DisableSyntax.asInstanceOf; KeyObject.symmetricKeySize is a number
  def catalog(alg: DER.Alg): Option[Keys[?]] = alg match
    case DER.Alg.Ed25519   => Some(node.ed25519)
    case DER.Alg.X25519    => Some(node.x25519)
    case DER.Alg.P256      => Some(node.p256)
    case DER.Alg.P384      => Some(node.p384)
    case DER.Alg.P521      => Some(node.p521)
    case DER.Alg.Secp256k1 => Some(node.secp256k1)
    case DER.Alg.MLDSA44   => Some(node.mldsa44)
    case DER.Alg.MLDSA65   => Some(node.mldsa65)
    case DER.Alg.MLDSA87   => Some(node.mldsa87)
    case DER.Alg.MLKEM768  => Some(node.mlkem768)
    case DER.Alg.MLKEM1024 => Some(node.mlkem1024)
    case DER.Alg.RSA       => Some(node.rsa)
end Platform

private[kufuli] object node:
  val c: js.Dynamic = nodeCrypto.asInstanceOf[js.Dynamic] // scalafix:ok DisableSyntax.asInstanceOf; the facade is untyped by design
  private val Buffer = js.Dynamic.global.Buffer
  // node:crypto takes JavaScript's null for "no digest" (EdDSA, ML-DSA).
  private val jsNull: js.Any = null.asInstanceOf[js.Any] // scalafix:ok DisableSyntax.null, DisableSyntax.asInstanceOf; a JavaScript null argument, not a Scala value
  def in(s: Slice[Read]): Int8Array = byteArray2Int8Array(s.toArray)

  // A secret's copy for node:crypto, the intermediate array wiped: the caller zeroes the result
  // once node is done.
  def staged(s: Slice[Read]): Int8Array =
    val a = s.toArray
    try byteArray2Int8Array(a)
    finally Slice.of(a).wipe()
  def out(b: js.Dynamic): Array[Byte] =
    val u = b.asInstanceOf[Uint8Array] // scalafix:ok DisableSyntax.asInstanceOf; every node:crypto result here is a Buffer
    val a = new Array[Byte](u.length)
    var i = 0 // scalafix:ok DisableSyntax.var; copies each Buffer node:crypto returns, on every operation's path
    while i < u.length do // scalafix:ok
      a(i) = u(i).toByte
      i += 1
    a

  // `b`'s octets, `b` then zeroed: a derived secret leaves node's buffer as soon as kufuli holds
  // it.
  def taken(b: js.Dynamic): Array[Byte] =
    val a = out(b)
    val _ = b.fill(0)
    a

  // Zeroes a buffer kufuli staged a secret in.
  def zero(b: Int8Array): Unit =
    val _ = b.asInstanceOf[js.Dynamic].fill(0) // scalafix:ok DisableSyntax.asInstanceOf; TypedArray.fill
  // node:crypto's callback error, `null` or absent on success, as the throwable `done` takes.
  def failure(err: js.Any | Null): Option[Throwable] = err.option.filterNot(js.isUndefined).map(js.JavaScriptException(_))

  val random: Random = new Random:
    private[kufuli] def fill(dst: Slice[Write]): Unit =
      val buf = new Int8Array(dst.length)
      val _ = c.randomFillSync(buf)
      val _ = Slice.of(buf.toArray).copyInto(dst)

  def hashing[D <: HashAlgorithm](name: String): Hashing[D] = new Hashing[D]:
    private[kufuli] def digest(data: Slice[Read]): Array[Byte] = out(c.createHash(name).update(in(data)).digest())
    private[kufuli] def hasher(): Hasher[D] = new Hasher[D]:
      private val h = c.createHash(name)
      private var closed = false // scalafix:ok DisableSyntax.var; the hasher's one owner closes it
      private def live(): Unit = if closed then throw IllegalStateException("hasher closed") // scalafix:ok DisableSyntax.throw; use after close is a programmer error
      def update(data: Slice[Read]): Unit =
        live()
        val _ = h.update(in(data))
      def digest: Digest[D] =
        live()
        Digest.adopt(out(h.copy().digest()))
      def close(): Unit = closed = true

  def mac[H <: HashAlgorithm](name: String): MAC[H] = new MAC[H]:
    private[kufuli] def tag(key: SecretHandle, data: Slice[Read]): Array[Byte] = out(c.createHmac(name, key).update(in(data)).digest())

  private def seal(name: String, key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], plaintext: Slice[Read]): Array[Byte] =
    val cipher = c.createCipheriv(name, key, in(nonce), js.Dynamic.literal(authTagLength = 16))
    val _ = cipher.setAAD(in(aad))
    out(cipher.update(in(plaintext))) ++ out(cipher.`final`()) ++ out(cipher.getAuthTag())
  private def open(name: String, key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], ciphertext: Slice[Read]): Option[Array[Byte]] =
    if ciphertext.length < 16 then None
    else
      val decipher = c.createDecipheriv(name, key, in(nonce), js.Dynamic.literal(authTagLength = 16))
      val _ = decipher.setAAD(in(aad))
      val _ = decipher.setAuthTag(in(ciphertext.drop(ciphertext.length - 16)))
      val body = out(decipher.update(in(ciphertext.take(ciphertext.length - 16))))
      try Some(body ++ out(decipher.`final`()))
      catch
        case _: js.JavaScriptException =>
          Slice.of(body).wipe()
          None
  def aead[A <: AeadAlgorithm](name: String): AEAD[A] = new AEAD[A]:
    private[kufuli] def encrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], plaintext: Slice[Read], dst: Slice[Write]): Unit =
      val n = Slice.of(seal(name, key, nonce, aad, plaintext)).copyInto(dst)
      require(n == dst.length, "the sealed length is the plaintext's and the tag")
    private[kufuli] def decrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], ciphertext: Slice[Read]): Option[Array[Byte]] =
      open(name, key, nonce, aad, ciphertext)
    // node:crypto has no reusable AEAD context: each record takes a cipher over the same KeyObject.
    private[kufuli] def engine(key: SecretHandle): Cipher.Engine = new Cipher.Engine:
      private[kufuli] def encrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Int =
        Slice.of(seal(name, key, nonce, aad, src)).copyInto(dst)
      private[kufuli] def decrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Option[Int] =
        open(name, key, nonce, aad, src).map { p =>
          try Slice.of(p).copyInto(dst)
          finally Slice.of(p).wipe()
        }
      def close(): Unit = ()

  final class Family[A <: Algorithm](kind: String, options: Int => js.Object, val der: DER.Alg) extends Keys[A]:
    private[kufuli] def generate(bits: Int): (PublicHandle, PrivateHandle) =
      val kp = c.generateKeyPairSync(kind, options(bits))
      (kp.publicKey, kp.privateKey)
    private[kufuli] def generate(bits: Int, done: Either[Throwable, (PublicHandle, PrivateHandle)] => Unit): Unit =
      val callback: js.Function3[js.Any | Null, js.Dynamic, js.Dynamic, Unit] = (err, pub, priv) => done(failure(err).toLeft((pub, priv)))
      val _ = c.generateKeyPair(kind, options(bits), callback)
    // SEC 1 2.3.4: a compressed point is expanded before the key object is made, which then holds and
    // exports the uncompressed form, as the JDK and aws-lc export it, so a key id over the SPKI is the
    // same everywhere.
    private def curve: Option[String] = der match
      case DER.Alg.P256      => Some("prime256v1")
      case DER.Alg.P384      => Some("secp384r1")
      case DER.Alg.P521      => Some("secp521r1")
      case DER.Alg.Secp256k1 => Some("secp256k1")
      case _                 => None
    private def uncompressed(spki: Slice[Read]): Option[Array[Byte]] =
      for
        name <- curve
        point <- DER.spkiBits(spki).toOption.map(_.toArray).filter(p => p.nonEmpty && (p(0) == 2 || p(0) == 3))
        full <- DER.withPoint(
                  spki,
                  out(c.ECDH.convertKey(Buffer.from(byteArray2Int8Array(point)), name, js.undefined, js.undefined, "uncompressed"))
                )
      yield full
    private[kufuli] def publicOf(spki: Slice[Read]): Either[Refused.type, PublicHandle] =
      try
        Right(
          c.createPublicKey(
            js.Dynamic.literal(key = Buffer.from(in(uncompressed(spki).fold(spki)(Slice.of(_)))), format = "der", `type` = "spki")
          )
        )
      catch case _: js.JavaScriptException => Left(Refused)
    private[kufuli] def privateOf(pkcs8: Slice[Read]): Either[Refused.type, PrivateHandle] =
      val octets = staged(pkcs8)
      try Right(c.createPrivateKey(js.Dynamic.literal(key = octets, format = "der", `type` = "pkcs8")))
      catch case _: js.JavaScriptException => Left(Refused)
      finally zero(octets)
    private[kufuli] def spki(key: PublicHandle): Array[Byte] = out(key.`export`(js.Dynamic.literal(`type` = "spki", format = "der")))
    private[kufuli] def pkcs8(key: PrivateHandle): Option[Array[Byte]] = Some(
      taken(key.`export`(js.Dynamic.literal(`type` = "pkcs8", format = "der")))
    )
  end Family
  final class RawFamily[A <: Algorithm](family: Family[A]) extends RawKeys[A]:
    private[kufuli] def publicRaw(raw: Slice[Read]): Either[Refused.type, PublicHandle] =
      family.publicOf(Slice.of(DER.spkiOf(family.der, raw.toArray)))
    private[kufuli] def raw(key: PublicHandle): Array[Byte] = demand(DER.spkiBits(Slice.of(family.spki(key)))).toArray
  def derives[A <: Algorithm]: DerivesPublic[A] = new DerivesPublic[A]:
    private[kufuli] def publicOf(key: PrivateHandle): PublicHandle = c.createPublicKey(key)

  private def none(bits: Int): js.Object =
    val _ = bits
    js.Dynamic.literal()
  private def curve(name: String)(bits: Int): js.Object =
    val _ = bits
    js.Dynamic.literal(namedCurve = name)
  val ed25519: Family[Ed25519] = Family("ed25519", none, DER.Alg.Ed25519)
  val x25519: Family[X25519] = Family("x25519", none, DER.Alg.X25519)
  val p256: Family[P256] = Family("ec", curve("P-256"), DER.Alg.P256)
  val p384: Family[P384] = Family("ec", curve("P-384"), DER.Alg.P384)
  val p521: Family[P521] = Family("ec", curve("P-521"), DER.Alg.P521)
  val secp256k1: Family[Secp256k1] = Family("ec", curve("secp256k1"), DER.Alg.Secp256k1)
  val mldsa44: Family[MLDSA44] = Family("ml-dsa-44", none, DER.Alg.MLDSA44)
  val mldsa65: Family[MLDSA65] = Family("ml-dsa-65", none, DER.Alg.MLDSA65)
  val mldsa87: Family[MLDSA87] = Family("ml-dsa-87", none, DER.Alg.MLDSA87)
  val mlkem768: Family[MLKEM768] = Family("ml-kem-768", none, DER.Alg.MLKEM768)
  val mlkem1024: Family[MLKEM1024] = Family("ml-kem-1024", none, DER.Alg.MLKEM1024)
  val rsa: Family[RSA] = Family("rsa", bits => js.Dynamic.literal(modulusLength = bits), DER.Alg.RSA)

  private def hashName(h: HashSpec[?]): String = h.name.toLowerCase.nn.replace("-", "").nn
  def signing[A <: SignatureAlgorithm](options: (js.Dynamic, Scheme[A]) => (js.Any, js.Dynamic)): Signing[A] = new Signing[A]:
    private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[A]): Array[Byte] =
      val (alg, opts) = options(key, scheme)
      out(c.sign(alg, in(data), opts))
    private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[A]): Boolean =
      val (alg, opts) = options(key, scheme)
      try c.verify(alg, in(data), opts, in(signature)).asInstanceOf[Boolean] // scalafix:ok DisableSyntax.asInstanceOf; node:crypto.verify returns a boolean
      catch case _: js.JavaScriptException => false
  def pure[A <: SignatureAlgorithm]: Signing[A] = signing((k, _) => (jsNull, k))
  def ecdsa[C <: Curve]: Signing[C] = signing {
    case (k, Scheme.ECDSA(h)) => (hashName(h), js.Dynamic.literal(key = k, dsaEncoding = "ieee-p1363"))
    case (k, _)               => (jsNull, k)
  }
  val rsaSigning: Signing[RSA] = signing {
    case (k, Scheme.RSAPKCS1(h))  => (hashName(h), js.Dynamic.literal(key = k, padding = c.constants.RSA_PKCS1_PADDING))
    case (k, Scheme.RSAPKCS1SHA1) => ("sha1", js.Dynamic.literal(key = k, padding = c.constants.RSA_PKCS1_PADDING))
    case (k, Scheme.RSAPSS(h))    =>
      (hashName(h), js.Dynamic.literal(key = k, padding = c.constants.RSA_PKCS1_PSS_PADDING, saltLength = h.length))
    case (k, _) => (jsNull, k)
  }

  // diffieHellman takes x25519 and ec KeyObjects alike. Every secret node:crypto returns below - an agreed or
  // encapsulated secret, an unwrapped or decrypted key, a key's export - leaves its buffer through `taken`, and every
  // key kufuli hands it is staged and zeroed.
  def agreement[A <: AgreementAlgorithm]: Agreement[A] = new Agreement[A]:
    private[kufuli] def agree(key: PrivateHandle, peer: PublicHandle): Array[Byte] =
      taken(c.diffieHellman(js.Dynamic.literal(privateKey = key, publicKey = peer)))

  def kem[K <: KemAlgorithm]: KEM[K] = new KEM[K]:
    private[kufuli] def encapsulate(key: PublicHandle): (Array[Byte], Array[Byte]) =
      val r = c.encapsulate(key)
      (taken(r.sharedKey), out(r.ciphertext))
    private[kufuli] def decapsulate(key: PrivateHandle, ciphertext: Slice[Read]): Array[Byte] = taken(c.decapsulate(key, in(ciphertext)))

  val kdf: KDF = new KDF:
    private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte] =
      // The salt is a secret where a protocol passes one (HPKE's key schedule passes the KEM's shared secret, TLS 1.3's
      // its derived secrets), so it is staged and zeroed as the input is.
      val key = if salt.isEmpty then byteArray2Int8Array(new Array[Byte](hash.length)) else node.staged(salt)
      val staged = node.staged(ikm)
      try taken(c.createHmac(hashName(hash), key).update(staged).digest())
      finally
        zero(key)
        zero(staged)
    private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte] =
      val result = new Array[Byte](length)
      var t = Array.emptyByteArray // scalafix:ok DisableSyntax.var; one HMAC per output block, chained on the last
      var i = 0 // scalafix:ok
      val staged = node.staged(prk)
      try
        while i * hash.length < length do // scalafix:ok
          val joined = t ++ info.toArray :+ (i + 1).toByte // T(i-1) | info | i, T(i-1) secret
          val block = byteArray2Int8Array(joined)
          Slice.of(joined).wipe()
          Slice.of(t).wipe()
          t = taken(c.createHmac(hashName(hash), staged).update(block).digest())
          zero(block)
          System.arraycopy(t, 0, result, i * hash.length, math.min(hash.length, length - i * hash.length))
          i += 1
        result
      finally
        zero(staged)
        Slice.of(t).wipe()
      end try
    end expand
    private[kufuli] def pbkdf2(
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      length: Int): Array[Byte] =
      val staged = node.staged(password)
      try taken(c.pbkdf2Sync(staged, in(salt), iterations, length, hashName(hash)))
      finally zero(staged)
    // The staged password is node's until the callback runs (libuv's pool reads it), so it is zeroed there, or at once
    // when the call itself refuses.
    private[kufuli] def pbkdf2(
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      length: Int,
      done: Either[Throwable, Array[Byte]] => Unit): Unit =
      val staged = node.staged(password)
      val callback: js.Function2[js.Any | Null, js.Dynamic, Unit] = (err, derived) =>
        zero(staged)
        done(failure(err).toLeft(taken(derived)))
      try
        val _ = c.pbkdf2(staged, in(salt), iterations, length, hashName(hash), callback)
      catch
        case t: js.JavaScriptException =>
          zero(staged)
          done(Left(t))
    end pbkdf2

  def wrap[W <: WrapAlgorithm](name: String, iv: String): Wrap[W] = new Wrap[W]:
    private[kufuli] def wrap(kek: SecretHandle, target: Slice[Read]): Array[Byte] =
      val cipher = c.createCipheriv(name, kek, Buffer.from(iv, "hex"))
      val staged = node.staged(target)
      try out(cipher.update(staged)) ++ out(cipher.`final`())
      finally zero(staged)
    private[kufuli] def wrapKey(kek: SecretHandle, target: SecretHandle): Array[Byte] =
      val material = taken(target.`export`())
      try wrap(kek, Slice.of(material))
      finally Slice.of(material).wipe()
    private[kufuli] def unwrap(kek: SecretHandle, wrapped: Slice[Read]): Option[Array[Byte]] =
      try
        val d = c.createDecipheriv(name, kek, Buffer.from(iv, "hex"))
        val first = taken(d.update(in(wrapped)))
        try
          val last = taken(d.`final`())
          try Some(first ++ last)
          finally Slice.of(last).wipe()
        finally Slice.of(first).wipe()
      catch case _: js.JavaScriptException => None

  val rsaCrypt: RSACrypt = new RSACrypt:
    private def options(key: js.Dynamic, scheme: RSAEncryption): js.Dynamic = scheme match
      case interop.PKCS1v15 => js.Dynamic.literal(key = key, padding = c.constants.RSA_PKCS1_PADDING)
      case interop.OAEPSHA1 => js.Dynamic.literal(key = key, padding = c.constants.RSA_PKCS1_OAEP_PADDING, oaepHash = "sha1")
      case OAEP(h)          => js.Dynamic.literal(key = key, padding = c.constants.RSA_PKCS1_OAEP_PADDING, oaepHash = hashName(h))
      // Node takes one OAEP hash for the label and MGF1 alike, so it has no `SplitMGF1` and no call reaches here.
      case OAEP.Split(_, _) => throw UnsupportedOperationException("OAEP with a separate MGF1 hash") // scalafix:ok DisableSyntax.throw; unreachable without SplitMGF1
    private[kufuli] def encrypt(key: PublicHandle, plaintext: Slice[Read], scheme: RSAEncryption): Array[Byte] =
      val staged = node.staged(plaintext) // a key in transport, as JWE's RSA-OAEP carries one
      try out(c.publicEncrypt(options(key, scheme), staged))
      finally zero(staged)
    private[kufuli] def decrypt(key: PrivateHandle, ciphertext: Slice[Read], scheme: RSAEncryption): Option[Array[Byte]] =
      try Some(taken(c.privateDecrypt(options(key, scheme), in(ciphertext))))
      catch case _: js.JavaScriptException => None

  // CFB is a stream mode in OpenSSL, so the PKCS#7 padding the JDK applies to CFB is applied here.
  private def pad(data: Array[Byte]): Array[Byte] =
    val n = 16 - data.length % 16
    data ++ Array.fill(n)(n.toByte)
  private def unpad(data: Array[Byte]): Option[Array[Byte]] =
    data.lastOption
      .map(_ & 0xff)
      .filter(n => n >= 1 && n <= 16 && n <= data.length && data.takeRight(n).forall(_ == n.toByte))
      .map(n => data.dropRight(n))
  private def nodeName(name: String, keyLength: Int): (String, Boolean) = name match
    case "AES/ECB/PKCS5Padding" => (s"aes-${keyLength * 8}-ecb", false)
    case "AES/CBC/PKCS5Padding" => (s"aes-${keyLength * 8}-cbc", false)
    case "AES/CFB/PKCS5Padding" => (s"aes-${keyLength * 8}-cfb", true)
    case _                      => ("des-ede3", false)
  val blocks: interop.Blocks = new interop.Blocks:
    private[kufuli] def encrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Array[Byte] =
      val (n, manual) = nodeName(name, Platform.secretLength(key))
      val cipher = c.createCipheriv(n, key, iv.fold[js.Any](jsNull)(in(_)))
      val body = if manual then pad(data.toArray) else data.toArray
      out(cipher.update(byteArray2Int8Array(body))) ++ out(cipher.`final`())
    private[kufuli] def decrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Option[Array[Byte]] =
      val (n, manual) = nodeName(name, Platform.secretLength(key))
      try
        val d = c.createDecipheriv(n, key, iv.fold[js.Any](jsNull)(in(_)))
        val plain = out(d.update(in(data))) ++ out(d.`final`())
        if manual then unpad(plain) else Some(plain)
      catch case _: js.JavaScriptException => None

  // RFC 9001 5.4: AES-ECB of the sample, or OpenSSL's `chacha20`, whose 16-byte IV is exactly the sample - a 4-byte
  // little-endian counter, then the 12-byte nonce - over 5 zero bytes. Prepared once per protector: one AES-ECB cipher,
  // padding off, one `update` per sample; ChaCha20's cipher is made per sample, since node:crypto takes a cipher's IV
  // only at its creation.
  def headerProtection[A <: AeadAlgorithm](chacha: Boolean): HeaderProtection[A] = new HeaderProtection[A]:
    private[kufuli] def engine(key: SecretHandle): HeaderProtector.Engine =
      val ecb =
        if chacha then None
        else
          val cipher = c.createCipheriv(s"aes-${Platform.secretLength(key) * 8}-ecb", key, jsNull)
          val _ = cipher.setAutoPadding(false)
          Some(cipher)
      val zeros = byteArray2Int8Array(new Array[Byte](5))
      new HeaderProtector.Engine:
        private[kufuli] def mask(sample: Slice[Read], dst: Slice[Write]): Unit =
          val stream = ecb.fold(out(c.createCipheriv("chacha20", key, in(sample)).update(zeros)))(e => out(e.update(in(sample))))
          val _ = Slice.of(stream).take(5).copyInto(dst)
        def close(): Unit = ()
    end engine
end node

// ---- the Node capability table ----------------------------------------------------------------
private[kufuli] trait RandomPlatform:
  given random: Random = node.random
private[kufuli] trait HashingPlatform:
  given sha1: Hashing[SHA1] = node.hashing("sha1")
  given sha256: Hashing[SHA256] = node.hashing("sha256")
  given sha384: Hashing[SHA384] = node.hashing("sha384")
  given sha512: Hashing[SHA512] = node.hashing("sha512")
  given sha3_256: Hashing[SHA3_256] = node.hashing("sha3-256")
  given keccak256: Hashing[Keccak256] = node.hashing("keccak-256")
  given md5: Hashing[interop.MD5] = node.hashing("md5")
private[kufuli] trait MacPlatform:
  given hmacSha1: MAC[SHA1] = node.mac("sha1")
  given hmacSha256: MAC[SHA256] = node.mac("sha256")
  given hmacSha384: MAC[SHA384] = node.mac("sha384")
  given hmacSha512: MAC[SHA512] = node.mac("sha512")
private[kufuli] trait AeadPlatform:
  given aes128gcm: AEAD[AES128GCM] = node.aead("aes-128-gcm")
  given aes256gcm: AEAD[AES256GCM] = node.aead("aes-256-gcm")
  given chacha: AEAD[ChaCha20Poly1305] = node.aead("chacha20-poly1305")
  given gcmSiv: AEAD[AES256GCMSIV] = node.aead("aes-256-gcm-siv")
private[kufuli] trait HeaderProtectionPlatform:
  given aes128hp: HeaderProtection[AES128GCM] = node.headerProtection(chacha = false)
  given aes256hp: HeaderProtection[AES256GCM] = node.headerProtection(chacha = false)
  given chachaHp: HeaderProtection[ChaCha20Poly1305] = node.headerProtection(chacha = true)
private[kufuli] trait KeysPlatform:
  given ed25519: Keys[Ed25519] = node.ed25519
  given x25519: Keys[X25519] = node.x25519
  given p256: Keys[P256] = node.p256
  given p384: Keys[P384] = node.p384
  given p521: Keys[P521] = node.p521
  given secp256k1: Keys[Secp256k1] = node.secp256k1
  given mldsa44: Keys[MLDSA44] = node.mldsa44
  given mldsa65: Keys[MLDSA65] = node.mldsa65
  given mldsa87: Keys[MLDSA87] = node.mldsa87
  given mlkem768: Keys[MLKEM768] = node.mlkem768
  given mlkem1024: Keys[MLKEM1024] = node.mlkem1024
  given rsa: Keys[RSA] = node.rsa
end KeysPlatform
private[kufuli] trait RawKeysPlatform:
  given ed25519Raw: RawKeys[Ed25519] = node.RawFamily(node.ed25519)
  given x25519Raw: RawKeys[X25519] = node.RawFamily(node.x25519)
  given mldsa44Raw: RawKeys[MLDSA44] = node.RawFamily(node.mldsa44)
  given mldsa65Raw: RawKeys[MLDSA65] = node.RawFamily(node.mldsa65)
  given mldsa87Raw: RawKeys[MLDSA87] = node.RawFamily(node.mldsa87)
  given mlkem768Raw: RawKeys[MLKEM768] = node.RawFamily(node.mlkem768)
  given mlkem1024Raw: RawKeys[MLKEM1024] = node.RawFamily(node.mlkem1024)
private[kufuli] trait DerivesPublicPlatform:
  given ed25519Public: DerivesPublic[Ed25519] = node.derives
  given x25519Public: DerivesPublic[X25519] = node.derives
  given p256Public: DerivesPublic[P256] = node.derives
  given p384Public: DerivesPublic[P384] = node.derives
  given p521Public: DerivesPublic[P521] = node.derives
  given secp256k1Public: DerivesPublic[Secp256k1] = node.derives
  given mldsa44Public: DerivesPublic[MLDSA44] = node.derives
  given mldsa65Public: DerivesPublic[MLDSA65] = node.derives
  given mldsa87Public: DerivesPublic[MLDSA87] = node.derives
  given mlkem768Public: DerivesPublic[MLKEM768] = node.derives
  given mlkem1024Public: DerivesPublic[MLKEM1024] = node.derives
  given rsaPublic: DerivesPublic[RSA] = node.derives
end DerivesPublicPlatform
private[kufuli] trait SigningPlatform:
  given ed25519Signing: Signing[Ed25519] = node.pure
  given p256Signing: Signing[P256] = node.ecdsa
  given p384Signing: Signing[P384] = node.ecdsa
  given p521Signing: Signing[P521] = node.ecdsa
  given secp256k1Signing: Signing[Secp256k1] = node.ecdsa

  /** secp256k1 for the paths whose algorithm is data. */
  private[kufuli] def secp256k1: Option[Signing[Secp256k1]] = Some(secp256k1Signing)
  given mldsa44Signing: Signing[MLDSA44] = node.pure
  given mldsa65Signing: Signing[MLDSA65] = node.pure
  given mldsa87Signing: Signing[MLDSA87] = node.pure
  given rsaSigning: Signing[RSA] = node.rsaSigning
end SigningPlatform
private[kufuli] trait AgreementPlatform:
  given x25519Agreement: Agreement[X25519] = node.agreement
  given p256Agreement: Agreement[P256] = node.agreement
  given p384Agreement: Agreement[P384] = node.agreement
  given p521Agreement: Agreement[P521] = node.agreement
  given secp256k1Agreement: Agreement[Secp256k1] = node.agreement
private[kufuli] trait KemPlatform:
  given mlkem768Kem: KEM[MLKEM768] = node.kem
  given mlkem1024Kem: KEM[MLKEM1024] = node.kem
private[kufuli] trait KdfPlatform:
  given kdf: KDF = node.kdf
// node:crypto's asynchronous forms, which run on libuv's pool and leave the event loop serving the program. Scala.js
// has one thread and `IO.blocking` runs on it, so the effect tier runs work that holds a thread through these.
// Each calls `done` once, from the loop.
private[kufuli] trait KeysOffload:
  private[kufuli] def generate(bits: Int, done: Either[Throwable, (PublicHandle, PrivateHandle)] => Unit): Unit
private[kufuli] trait KDFOffload:
  private[kufuli] def pbkdf2(
    hash: HashSpec[? <: SHA2 | SHA1],
    password: Slice[Read],
    salt: Slice[Read],
    iterations: Int,
    length: Int,
    done: Either[Throwable, Array[Byte]] => Unit): Unit
private[kufuli] trait WrapPlatform:
  given aes256kwp: Wrap[AES256KWP] = node.wrap("id-aes256-wrap-pad", "a65959a6")
  given aes128kwp: Wrap[AES128KWP] = node.wrap("id-aes128-wrap-pad", "a65959a6")
  given aes256kw: Wrap[AES256KW] = node.wrap("id-aes256-wrap", "a6a6a6a6a6a6a6a6")
  given aes128kw: Wrap[AES128KW] = node.wrap("id-aes128-wrap", "a6a6a6a6a6a6a6a6")
private[kufuli] trait RSACryptPlatform:
  given rsaCrypt: RSACrypt = node.rsaCrypt
// Absent: node:crypto's OAEP takes one hash for the label and MGF1 alike.
private[kufuli] trait SplitMGF1Platform
private[kufuli] trait BlocksPlatform:
  given blocks: interop.Blocks = node.blocks
// The page sealer is C over aws-lc: Scala Native only.
private[kufuli] trait PageSealerPlatform
private[kufuli] trait PageSealerTransfer
