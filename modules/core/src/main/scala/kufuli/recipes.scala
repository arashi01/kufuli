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

/** HPKE (RFC 9180) base mode: seal to a reader's public key. Composed over the platform's
  * agreement, HKDF-SHA256 and AEAD, the same on every back end. Two KEMs: DHKEM(X25519) and
  * DHKEM(P-256), the curve a TPM, a Secure Enclave, an HSM or a KMS agrees on, so a reader's key
  * can be kept by a holder. Opening needs only the Diffie-Hellman output, so a key a holder keeps
  * opens too.
  */
object HPKE:
  /** A KEM (RFC 9180 7.1): DHKEM over the agreement family `K` with HKDF-SHA256, its id and its
    * encapsulated key's length.
    */
  sealed abstract class Kem[K <: AgreementAlgorithm] private[kufuli] (private[kufuli] val id: Int, private[kufuli] val encLength: Int):
    // An ephemeral key pair for one seal.
    private[kufuli] def ephemeral()(using Keys[K], RawKeys[K], Agreement[K], Random): KeyPair[K]

    // An encapsulated key read back (DeserializePublicKey): its length the KEM's, its point
    // validated.
    final private[kufuli] def deserialize(enc: Slice[Read])(using RawKeys[K]): Either[InvalidKey, PublicKey[K]] =
      if enc.length == encLength then PublicKey.parse(PublicKey)(keyType)(Raw(enc)) else Left(InvalidKey.Malformed)
    private[kufuli] def keyType: KeyType[K]
  object Kem:
    /** DHKEM(X25519, HKDF-SHA256), 0x0020. Its ephemeral key is drawn from `Random`, so a test's
      * seeded source reproduces a seal; its public half is X25519(sk, 9) (RFC 7748 6.1), which
      * every back end computes.
      */
    given x25519: Kem[X25519] = new Kem[X25519](0x0020, 32):
      private[kufuli] def keyType: KeyType[X25519] = X25519
      private[kufuli] def ephemeral()(using keys: Keys[X25519], raw: RawKeys[X25519], ag: Agreement[X25519], r: Random): KeyPair[X25519] =
        val drawn = new Array[Byte](32)
        r.fill(Slice.of(drawn))
        val sk =
          try demand(PrivateKey.of(X25519)(Slice.of(drawn)))
          finally Slice.of(drawn).wipe()
        val basePoint = demand(PublicKey.parse(X25519)(Raw(Slice.of(Array[Byte](9) ++ new Array[Byte](31)))))
        val public = sk.agree(basePoint)
        try KeyPair(demand(PublicKey.parse(X25519)(Raw(Slice.of(public.use(_.toArray))))), sk)
        finally public.destroy()

    /** DHKEM(P-256, HKDF-SHA256), 0x0010. Its ephemeral key is the platform's own generation: the
      * JDK derives no public key from a private one, so a seeded `Random` does not reproduce a
      * P-256 seal.
      */
    given p256: Kem[P256] = new Kem[P256](0x0010, 65):
      private[kufuli] def keyType: KeyType[P256] = P256
      private[kufuli] def ephemeral()(using Keys[P256], RawKeys[P256], Agreement[P256], Random): KeyPair[P256] = KeyType.generate(P256)()
  end Kem

  /** A ciphersuite: the KEM over `K`, HKDF-SHA256 and AEAD `A`. */
  final class Suite[K <: AgreementAlgorithm, A <: AeadAlgorithm] private[kufuli] (
    private[kufuli] val kem: Kem[K],
    private[kufuli] val aeadId: Int,
    private[kufuli] val aead: AeadSpec[A])
  object Suite:
    val X25519AES128GCM: Suite[X25519, AES128GCM] = new Suite(Kem.x25519, 1, AES128GCM)
    val X25519AES256GCM: Suite[X25519, AES256GCM] = new Suite(Kem.x25519, 2, AES256GCM)
    val X25519ChaCha20Poly1305: Suite[X25519, ChaCha20Poly1305] = new Suite(Kem.x25519, 3, ChaCha20Poly1305)
    val P256AES128GCM: Suite[P256, AES128GCM] = new Suite(Kem.p256, 1, AES128GCM)
    val P256AES256GCM: Suite[P256, AES256GCM] = new Suite(Kem.p256, 2, AES256GCM)
    val P256ChaCha20Poly1305: Suite[P256, ChaCha20Poly1305] = new Suite(Kem.p256, 3, ChaCha20Poly1305)

    // ChaCha20-Poly1305 under the KEM over `K`: the escrow's suite for an organisation's key of
    // either family.
    private[kufuli] def chacha[K <: AgreementAlgorithm](kem: Kem[K]): Suite[K, ChaCha20Poly1305] = new Suite(kem, 3, ChaCha20Poly1305)

  /** The encapsulated key and the ciphertext a reader needs. */
  final case class Sealed(enc: Bytes, ciphertext: Bytes) derives CanEqual

  private val v1 = "HPKE-v1".getBytes("US-ASCII").nn
  private def i2osp(v: Int, n: Int): Array[Byte] = Array.tabulate(n)(i => (v >>> (8 * (n - 1 - i))).toByte)
  private def ascii(s: String): Array[Byte] = s.getBytes("US-ASCII").nn
  // The labelled input holds the Diffie-Hellman output, so it is wiped once Extract has read it.
  private def labeledExtract(suite: Array[Byte], salt: Array[Byte], label: String, ikm: Array[Byte])(using k: KDF): Array[Byte] =
    val labeled = v1 ++ suite ++ ascii(label) ++ ikm
    try k.extract(SHA256, Slice.of(salt), Slice.of(labeled))
    finally Slice.of(labeled).wipe()
  private def labeledExpand(suite: Array[Byte], prk: Array[Byte], label: String, info: Array[Byte], length: Int)(using
    k: KDF): Array[Byte] =
    k.expand(SHA256, Slice.of(prk), Slice.of(i2osp(length, 2) ++ v1 ++ suite ++ ascii(label) ++ info), length)
  private def wipe(arrays: Array[Byte]*): Unit = arrays.foreach(a => Slice.of(a).wipe())

  private def sharedSecret(kem: Kem[?], dh: Array[Byte], enc: Array[Byte], recipient: Array[Byte])(using KDF): Array[Byte] =
    val kemSuite = ascii("KEM") ++ i2osp(kem.id, 2)
    val prk = labeledExtract(kemSuite, Array.emptyByteArray, "eae_prk", dh)
    try labeledExpand(kemSuite, prk, "shared_secret", enc ++ recipient, 32)
    finally wipe(prk)

  private def schedule[A <: AeadAlgorithm](suite: Suite[?, A], shared: Array[Byte], info: Slice[Read])(using
    KDF): (Array[Byte], Array[Byte]) =
    val id = ascii("HPKE") ++ i2osp(suite.kem.id, 2) ++ i2osp(0x0001, 2) ++ i2osp(suite.aeadId, 2)
    val pskIdHash = labeledExtract(id, Array.emptyByteArray, "psk_id_hash", Array.emptyByteArray)
    val infoHash = labeledExtract(id, Array.emptyByteArray, "info_hash", info.toArray)
    val context = Array[Byte](0) ++ pskIdHash ++ infoHash
    val secret = labeledExtract(id, shared, "secret", Array.emptyByteArray)
    try
      (labeledExpand(id, secret, "key", context, suite.aead.keyLength),
       labeledExpand(id, secret, "base_nonce", context, suite.aead.nonceLength)
      )
    finally wipe(secret, shared)
  end schedule

  /** The reader's side once the Diffie-Hellman output is in hand: whoever computed it. */
  private[kufuli] def openWith[A <: AeadAlgorithm](
    suite: Suite[?, A],
    dh: Array[Byte],
    recipient: Array[Byte],
    box: Sealed,
    info: Slice[Read],
    aad: Slice[Read])(using
    a: AEAD[A],
    k: KDF
  ): Either[AuthFailed.type, Slice[Write]] =
    val (aeadKey, nonce) = schedule(suite, sharedSecret(suite.kem, dh, box.enc.toSlice.toArray, recipient), info)
    val key = SecretKey.adopt[A](aeadKey)
    try key.use(h => a.decrypt(h, Slice.of(nonce), aad, box.ciphertext.toSlice)).map(Slice.of(_)).toRight(AuthFailed)
    finally
      key.destroy(); wipe(dh)
  end openWith

  extension (h: HPKE.type)
    /** Seal `plaintext` so that only the holder of `to`'s private key can open it. */
    def seal[K <: AgreementAlgorithm, A <: AeadAlgorithm](
      suite: Suite[K, A],
      to: PublicKey[K],
      info: Slice[Read],
      aad: Slice[Read],
      plaintext: Slice[Read])(using
      keys: Keys[K],
      raw: RawKeys[K],
      ag: Agreement[K],
      a: AEAD[A],
      k: KDF,
      r: Random
    ): Sealed =
      val ephemeral = suite.kem.ephemeral()
      val enc = ephemeral.publicKey.raw.toSlice.toArray
      val agreed = ephemeral.privateKey.agree(to)
      val dh = agreed.use(_.toArray)
      agreed.destroy()
      ephemeral.privateKey.destroy()
      val (aeadKey, nonce) = schedule(suite, sharedSecret(suite.kem, dh, enc, to.raw.toSlice.toArray), info)
      wipe(dh)
      val key = SecretKey.adopt[A](aeadKey)
      try
        Sealed(Bytes(enc),
               Bytes.fill(plaintext.length + AEAD.tagLength)(dst => key.use(h => a.encrypt(h, Slice.of(nonce), aad, plaintext, dst)))
        )
      finally key.destroy()
    end seal

    /** Open with the reader's key pair (RFC 9180 Decap binds the recipient's public key). */
    def open[K <: AgreementAlgorithm, A <: AeadAlgorithm](
      suite: Suite[K, A],
      recipient: KeyPair[K],
      box: Sealed,
      info: Slice[Read],
      aad: Slice[Read])(using
      raw: RawKeys[K],
      ag: Agreement[K],
      a: AEAD[A],
      k: KDF
    ): Either[AuthFailed.type | InvalidKey, Slice[Write]] =
      suite.kem.deserialize(box.enc.toSlice).left.map[AuthFailed.type | InvalidKey](identity).flatMap { ephemeral =>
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

  private[kufuli] val info: Array[Byte] = "kufuli escrow v1".getBytes("US-ASCII").nn
  private def kek(keeper: SecretKey[HMAC[SHA256]], organisation: Slice[Read], salt: Slice[Read])(using
    m: MAC[SHA256],
    k: KDF): SecretKey[AES256KWP] =
    val ikm = organisation.toArray ++ salt.toArray
    val prk = keeper.tag(Slice.of(ikm)).octets
    try SecretKey.adopt(k.expand(SHA256, Slice.of(prk), Slice.of(info), 32))
    finally
      Slice.of(prk).wipe(); Slice.of(ikm).wipe()

  extension (e: Escrow.type)
    /** The record for `root`: its organisation's share sealed to the organisation's key, X25519 or
      * P-256 (a key an HSM, a TPM or a KMS can keep).
      */
    def split[K <: AgreementAlgorithm, A <: AeadAlgorithm](root: SecretKey[A], keeper: SecretKey[HMAC[SHA256]], organisation: PublicKey[K])(
      using
      HPKE.Kem[K],
      Keys[K],
      RawKeys[K],
      Agreement[K],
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
        Record(salt, wrapped, HPKE.seal(HPKE.Suite.chacha(summon[HPKE.Kem[K]]), organisation, Slice.of(info), Slice.of(info), Slice.of(share)))
      finally
        wrapping.destroy(); Slice.of(share).wipe()
    end split

    /** The organisation's share, opened with the organisation's key pair, in memory the caller
      * wipes once it has sent it to the unit for `recover`.
      */
    def openShare[K <: AgreementAlgorithm](record: Record, organisation: KeyPair[K])(using
      HPKE.Kem[K],
      RawKeys[K],
      Agreement[K],
      AEAD[ChaCha20Poly1305],
      KDF
    ): Either[AuthFailed.type | InvalidKey, Slice[Write]] =
      HPKE.open(HPKE)(HPKE.Suite.chacha(summon[HPKE.Kem[K]]), organisation, record.organisationShare, Slice.of(info), Slice.of(info))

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
