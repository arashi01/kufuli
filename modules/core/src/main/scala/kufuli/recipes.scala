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

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write
import boilerplate.codec

// Recipes: the safe path for a task, composed from published constructions over back-end primitives.
// None adds a primitive of kufuli's own.

/** A self-describing sealed ciphertext: `0x01 || nonce || ct || tag`, or `0x02 || keyId(4) || nonce
  * || ct || tag` under a keyring. The header is part of the associated data, so re-heading a box
  * fails to open.
  */
opaque type SealedBox[A <: AeadAlgorithm] = Bytes
object SealedBox:
  def parse[A <: AeadAlgorithm](spec: AeadSpec[A])(bytes: Slice[Read]): Either[codec.Malformed, SealedBox[A]] =
    val min = 1 + spec.nonceLength + spec.tagLength
    if bytes.length >= min && bytes(0) == 1.toByte || bytes.length >= min + 4 && bytes(0) == 2.toByte then Right(Bytes(bytes))
    else Left(codec.Malformed("not a sealed box"))
  extension [A <: AeadAlgorithm](b: SealedBox[A])
    def bytes: Bytes = b
    def toSlice: Slice[Read] = boilerplate.Bytes.toSlice(b)
  given canEqual: [A <: AeadAlgorithm] => CanEqual[SealedBox[A], SealedBox[A]] = CanEqual.derived

  private[kufuli] def seal[A <: AeadAlgorithm](key: SecretKey[A], id: Option[KeyId], plaintext: Slice[Read], aad: Slice[Read])(using
    a: AEAD[A],
    r: Random,
    spec: AeadSpec[A]
  ): SealedBox[A] =
    val header = id.fold(Array[Byte](1)) { i =>
      val h = new Array[Byte](5)
      h(0) = 2
      Slice.of(h).writeBE[Int](1, i.value)
      h
    }
    val nonce = Nonce.random(spec)
    // The box written once, where it is kept: header, nonce, then the ciphertext the back end writes in place.
    Bytes.fill(header.length + nonce.octets.length + plaintext.length + AEAD.tagLength) { dst =>
      val _ = Slice.of(header).copyInto(dst)
      val _ = Slice.of(nonce.octets).copyInto(dst.drop(header.length))
      key.use(k =>
        a.encrypt(k, Slice.of(nonce.octets), Slice.of(header ++ aad.toArray), plaintext, dst.drop(header.length + nonce.octets.length))
      )
    }
  end seal

  private[kufuli] def open[A <: AeadAlgorithm](key: SecretKey[A], box: SealedBox[A], aad: Slice[Read])(using
    a: AEAD[A],
    spec: AeadSpec[A]
  ): Either[AuthFailed.type, Slice[Write]] =
    val b = box.toSlice
    val headerLength = if b(0) == 2.toByte then 5 else 1
    val bound = b.take(headerLength).toArray ++ aad.toArray
    key
      .use(k => a.decrypt(k, b.slice(headerLength, headerLength + spec.nonceLength), Slice.of(bound), b.drop(headerLength + spec.nonceLength)))
      .map(Slice.of(_))
      .toRight(AuthFailed)

  private[kufuli] def keyId[A <: AeadAlgorithm](box: SealedBox[A]): Option[KeyId] =
    if box.toSlice(0) == 2.toByte then Some(KeyId(box.toSlice.readBE[Int](1))) else None
end SealedBox

/** An immutable ring of keys of one algorithm: seal or tag under the primary, open or verify under
  * any key it holds. Rotation is a value (`rotated`); a version-1 box opens by bounded trial.
  */
final class Keyring[A <: SymmetricAlgorithm] private (
  private[kufuli] val primary: (KeyId, SecretKey[A]),
  private[kufuli] val others: List[(KeyId, SecretKey[A])])
object Keyring:
  def of[A <: SymmetricAlgorithm](primary: (KeyId, SecretKey[A]), others: (KeyId, SecretKey[A])*): Either[DuplicateKeyId.type, Keyring[A]] =
    val ids = primary._1 :: others.map(_._1).toList
    if ids.distinct.length == ids.length then Right(new Keyring(primary, others.toList)) else Left(DuplicateKeyId)
  extension [A <: SymmetricAlgorithm](ring: Keyring[A])
    private[kufuli] def all: List[(KeyId, SecretKey[A])] = ring.primary :: ring.others
    def rotated(next: (KeyId, SecretKey[A])): Either[DuplicateKeyId.type, Keyring[A]] =
      if ring.all.exists(_._1 == next._1) then Left(DuplicateKeyId) else Right(new Keyring(next, ring.all))
  extension [A <: AeadAlgorithm](ring: Keyring[A])
    @targetName("ringSeal")
    def seal(plaintext: Slice[Read], aad: Slice[Read])(using AEAD[A], Random, AeadSpec[A]): SealedBox[A] =
      SealedBox.seal(ring.primary._2, Some(ring.primary._1), plaintext, aad)
    @targetName("ringOpen")
    def open(box: SealedBox[A], aad: Slice[Read])(using AEAD[A], AeadSpec[A]): Either[AuthFailed.type, Slice[Write]] =
      SealedBox.keyId(box) match
        case Some(id) => ring.all.collectFirst { case (i, k) if i == id => k }.toRight(AuthFailed).flatMap(SealedBox.open(_, box, aad))
        case None     => ring.all.iterator.map((_, k) => SealedBox.open(k, box, aad)).find(_.isRight).getOrElse(Left(AuthFailed))
  extension [H <: HashAlgorithm](ring: Keyring[HMAC[H]])
    @targetName("ringTag")
    def tag(data: Slice[Read])(using MAC[H]): Tag[HMAC[H]] = ring.primary._2.tag(data)
    @targetName("ringVerify")
    def verify(data: Slice[Read], tag: Tag[HMAC[H]])(using MAC[H]): Either[SignatureRejected.type, Unit] =
      if ring.all.exists((_, k) => k.verify(data, tag).isRight) then Right(()) else Left(SignatureRejected)
end Keyring

/** HPKE (RFC 9180) base mode: seal to a reader's public key. Composed over the platform's X25519,
  * HKDF-SHA256 and AEAD, the same on every back end. Opening needs only the Diffie-Hellman output,
  * so a key a holder keeps opens too.
  */
object HPKE:
  /** A ciphersuite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AEAD `A`. */
  final class Suite[A <: AeadAlgorithm] private (private[kufuli] val aeadId: Int, private[kufuli] val aead: AeadSpec[A])
  object Suite:
    val X25519AES128GCM: Suite[AES128GCM] = new Suite(1, AES128GCM)
    val X25519AES256GCM: Suite[AES256GCM] = new Suite(2, AES256GCM)
    val X25519ChaCha20Poly1305: Suite[ChaCha20Poly1305] = new Suite(3, ChaCha20Poly1305)

  /** The encapsulated key and the ciphertext a reader needs. */
  final case class Sealed(enc: Bytes, ciphertext: Bytes) derives CanEqual

  private val v1 = "HPKE-v1".getBytes("US-ASCII").nn
  private def i2osp(v: Int, n: Int): Array[Byte] = Array.tabulate(n)(i => (v >>> (8 * (n - 1 - i))).toByte)
  private def ascii(s: String): Array[Byte] = s.getBytes("US-ASCII").nn
  private def labeledExtract(suite: Array[Byte], salt: Array[Byte], label: String, ikm: Array[Byte])(using k: KDF): Array[Byte] =
    k.extract(SHA256, Slice.of(salt), Slice.of(v1 ++ suite ++ ascii(label) ++ ikm))
  private def labeledExpand(suite: Array[Byte], prk: Array[Byte], label: String, info: Array[Byte], length: Int)(using
    k: KDF): Array[Byte] =
    k.expand(SHA256, Slice.of(prk), Slice.of(i2osp(length, 2) ++ v1 ++ suite ++ ascii(label) ++ info), length)
  private def wipe(arrays: Array[Byte]*): Unit = arrays.foreach(a => Slice.of(a).wipe())

  private def kemSuite = ascii("KEM") ++ i2osp(0x0020, 2)
  private def sharedSecret(dh: Array[Byte], enc: Array[Byte], recipient: Array[Byte])(using KDF): Array[Byte] =
    val prk = labeledExtract(kemSuite, Array.emptyByteArray, "eae_prk", dh)
    try labeledExpand(kemSuite, prk, "shared_secret", enc ++ recipient, 32)
    finally wipe(prk)

  private def schedule[A <: AeadAlgorithm](suite: Suite[A], shared: Array[Byte], info: Slice[Read])(using KDF): (Array[Byte], Array[Byte]) =
    val id = ascii("HPKE") ++ i2osp(0x0020, 2) ++ i2osp(0x0001, 2) ++ i2osp(suite.aeadId, 2)
    val pskIdHash = labeledExtract(id, Array.emptyByteArray, "psk_id_hash", Array.emptyByteArray)
    val infoHash = labeledExtract(id, Array.emptyByteArray, "info_hash", info.toArray)
    val context = Array[Byte](0) ++ pskIdHash ++ infoHash
    val secret = labeledExtract(id, shared, "secret", Array.emptyByteArray)
    try
      (labeledExpand(id, secret, "key", context, suite.aead.keyLength),
       labeledExpand(id, secret, "base_nonce", context, suite.aead.nonceLength)
      )
    finally wipe(secret, shared)

  /** The reader's side once the Diffie-Hellman output is in hand: whoever computed it. */
  private[kufuli] def openWith[A <: AeadAlgorithm](
    suite: Suite[A],
    dh: Array[Byte],
    recipient: Array[Byte],
    box: Sealed,
    info: Slice[Read],
    aad: Slice[Read])(using
    a: AEAD[A],
    k: KDF
  ): Either[AuthFailed.type, Slice[Write]] =
    val (aeadKey, nonce) = schedule(suite, sharedSecret(dh, box.enc.toSlice.toArray, recipient), info)
    val key = SecretKey.adopt[A](aeadKey)
    try key.use(h => a.decrypt(h, Slice.of(nonce), aad, box.ciphertext.toSlice)).map(Slice.of(_)).toRight(AuthFailed)
    finally
      key.destroy(); wipe(dh)
  end openWith

  extension (h: HPKE.type)
    /** Seal `plaintext` so that only the holder of `to`'s private key can open it. */
    def seal[A <: AeadAlgorithm](suite: Suite[A], to: PublicKey[X25519], info: Slice[Read], aad: Slice[Read], plaintext: Slice[Read])(using
      keys: Keys[X25519],
      raw: RawKeys[X25519],
      ag: Agreement[X25519],
      a: AEAD[A],
      k: KDF,
      r: Random
    ): Sealed =
      // The ephemeral key is drawn from `Random`, so a test's seeded source reproduces a seal; its
      // public half is X25519(sk, 9) (RFC 7748 6.1), which every back end computes.
      val drawn = new Array[Byte](32)
      r.fill(Slice.of(drawn))
      val ephemeral =
        try demand(PrivateKey.of(X25519)(Slice.of(drawn)))
        finally Slice.of(drawn).wipe()
      val basePoint = demand(PublicKey.parse(X25519)(Raw(Slice.of(Array[Byte](9) ++ new Array[Byte](31)))))
      val encSecret = ephemeral.agree(basePoint)
      val enc = encSecret.use(_.toArray)
      encSecret.destroy()
      val agreed = ephemeral.agree(to)
      val dh = agreed.use(_.toArray)
      agreed.destroy()
      ephemeral.destroy()
      val (aeadKey, nonce) = schedule(suite, sharedSecret(dh, enc, to.raw.toSlice.toArray), info)
      wipe(dh)
      val key = SecretKey.adopt[A](aeadKey)
      try
        Sealed(Bytes(enc),
               Bytes.fill(plaintext.length + AEAD.tagLength)(dst => key.use(h => a.encrypt(h, Slice.of(nonce), aad, plaintext, dst)))
        )
      finally key.destroy()
    end seal

    /** Open with the reader's key pair (RFC 9180 Decap binds the recipient's public key). */
    def open[A <: AeadAlgorithm](suite: Suite[A], recipient: KeyPair[X25519], box: Sealed, info: Slice[Read], aad: Slice[Read])(using
      raw: RawKeys[X25519],
      ag: Agreement[X25519],
      a: AEAD[A],
      k: KDF
    ): Either[AuthFailed.type | InvalidKey, Slice[Write]] =
      PublicKey.parse(X25519)(Raw(box.enc.toSlice)).left.map[AuthFailed.type | InvalidKey](identity).flatMap { ephemeral =>
        val agreed = recipient.privateKey.agree(ephemeral)
        val dh = agreed.use(_.toArray)
        agreed.destroy()
        openWith(suite, dh, recipient.publicKey.raw.toSlice.toArray, box, info, aad)
      }
  end extension
end HPKE

/** Two-party recovery of a root. The keeper's share is an HMAC key - drawn at random, or derived
  * from the keeper's words with `kufuli.password.Argon2.deriveKey` - and the organisation's share
  * 32 random bytes sealed to the organisation's key (HPKE). The root is wrapped (AES-256-KWP) under
  * HKDF-Expand of HMAC(keeper share, organisation share || salt): HKDF-Extract with the keeper's
  * share as its key (RFC 5869), so only both shares derive it. Who holds each share is the
  * caller's.
  */
object Escrow:
  /** What is stored beside the unit: the salt, the wrapped root, and the organisation's sealed
    * share.
    */
  final case class Record(salt: Bytes, wrappedRoot: Bytes, organisationShare: HPKE.Sealed) derives CanEqual

  private val info = "kufuli escrow v1".getBytes("US-ASCII").nn
  private def kek(keeper: SecretKey[HMAC[SHA256]], organisation: Slice[Read], salt: Slice[Read])(using
    m: MAC[SHA256],
    k: KDF): SecretKey[AES256KWP] =
    val ikm = organisation.toArray ++ salt.toArray
    val prk = keeper.tag(Slice.of(ikm)).octets
    try SecretKey.adopt(k.expand(SHA256, Slice.of(prk), Slice.of(info), 32))
    finally
      Slice.of(prk).wipe(); Slice.of(ikm).wipe()

  extension (e: Escrow.type)
    def split[A <: AeadAlgorithm](root: SecretKey[A], keeper: SecretKey[HMAC[SHA256]], organisation: PublicKey[X25519])(using
      Keys[X25519],
      RawKeys[X25519],
      Agreement[X25519],
      AEAD[ChaCha20Poly1305],
      KDF,
      MAC[SHA256],
      Wrap[AES256KWP],
      WrapSpec[AES256KWP],
      Random
    ): Record =
      val share = Random.bytes(32).toArray
      val salt = Random.bytes(32)
      val wrapping = kek(keeper, Slice.of(share), salt.toSlice)
      try
        val wrapped = demand(wrapping.wrap(root)) // AES-KWP takes any length
        Record(salt, wrapped, HPKE.seal(HPKE.Suite.X25519ChaCha20Poly1305, organisation, Slice.of(info), Slice.of(info), Slice.of(share)))
      finally
        wrapping.destroy(); Slice.of(share).wipe()
    end split

    def recover[A <: AeadAlgorithm](record: Record, keeper: SecretKey[HMAC[SHA256]], organisationShare: Slice[Read], as: AeadSpec[A])(using
      KDF,
      MAC[SHA256],
      Wrap[AES256KWP]
    ): Either[AuthFailed.type | InvalidKey, SecretKey[A]] =
      val wrapping = kek(keeper, organisationShare, record.salt.toSlice)
      try wrapping.unwrap(record.wrappedRoot.toSlice, as)
      finally wrapping.destroy()
  end extension
end Escrow
