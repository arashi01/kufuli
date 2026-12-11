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
import boilerplate.codec
import world.Instant

import kufuli.*

/** COSE_Sign (RFC 9052 4.1): one payload signed by several signers, each signature under its own
  * protected header, tagged 98. kufuli's signed update metadata is carried in it.
  */
object CoseSign:
  // RFC 9052 4.4: the to-be-signed of one signer of a COSE_Sign.
  private[jose] def toBeSigned(bodyProtected: Array[Byte], signProtected: Array[Byte], payload: Array[Byte]): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Arr(
        List(
          Cbor.Item.Text("Signature"),
          Cbor.Item.Bytes(bodyProtected),
          Cbor.Item.Bytes(signProtected),
          Cbor.Item.Bytes(Array.emptyByteArray),
          Cbor.Item.Bytes(payload)
        )
      )
    )

  /** A parsed COSE_Sign: its payload, and each signature's algorithm and key id (protected, else
    * unprotected).
    */
  final class Message private[jose] (
    bodyProtected: Array[Byte],
    val payload: Bytes,
    entries: List[(Int, Option[Bytes], Array[Byte], Array[Byte])]):
    def signatures: List[(alg: Int, kid: Option[Bytes])] = entries.map((a, k, _, _) => (a, k))

    /** Verify signature `index` under `key`; its header `alg` must be `alg`. */
    def verify[A <: SignatureAlgorithm](index: Int, alg: CoseAlg[A], key: PublicKey[A])(using Signing[A]): Either[Rejected, Unit] =
      entries.lift(index).toRight(Rejected.Malformed).flatMap { (a, _, prot, sig) =>
        if a != alg.id then Left(Rejected.UntrustedAlgorithm)
        else
          key
            .verify(Slice.of(toBeSigned(bodyProtected, prot, payload.toArray)), Signature.adopt[A](sig), alg.scheme)
            .left
            .map(_ => Rejected.BadSignature)
      }
    private[jose] def signed(index: Int): Option[(Int, Option[Bytes], Slice[Read], Bytes)] =
      entries.lift(index).map((a, k, prot, sig) => (a, k, Slice.of(toBeSigned(bodyProtected, prot, payload.toArray)), Bytes(sig)))
    // Signature `index` with the to-be-signed it would have under `signProtected` in place of its own header.
    private[jose] def signedUnder(index: Int, signProtected: Array[Byte]): Option[(Slice[Read], Bytes)] =
      entries.lift(index).map((_, _, _, sig) => (Slice.of(toBeSigned(bodyProtected, signProtected, payload.toArray)), Bytes(sig)))
  end Message

  def parse(message: Slice[Read]): Either[Rejected, Message] = parse(message, Int.MaxValue)

  /** As `parse`, a message carrying more than `maxSignatures` signatures refused as
    * `TooManySignatures` before any is decoded.
    */
  def parse(message: Slice[Read], maxSignatures: Int): Either[Rejected, Message] =
    def entry(s: Cbor.Item): Option[(Int, Option[Bytes], Array[Byte], Array[Byte])] = s match
      case Cbor.Item.Arr(List(Cbor.Item.Bytes(prot), unprot, Cbor.Item.Bytes(sig))) =>
        Cbor.decode(Slice.of(prot)).flatMap { header =>
          header
            .int(1)
            .map(a =>
              (a.toInt,
               header
                 .bytes(4)
                 .orElse(unprot.bytes(4).orElse(unprot.at(4).collect { case Cbor.Item.Text(t) => t.getBytes("UTF-8").nn }))
                 .map(a => Bytes(a)),
               prot,
               sig
              )
            )
        }
      case _ => None
    boilerplate.Reader
      .parse(message) { r =>
        if Cbor.length(r, Cbor.untagged(r, 98), 4) != 4 then r.refuse("not a COSE_Sign of four items")
        val prot = Cbor.read(r)
        val _ = Cbor.read(r)
        val payload = Cbor.read(r)
        val signatures = Cbor.length(r, r.u8(), 4)
        (prot, payload) match
          case (Cbor.Item.Bytes(p), Cbor.Item.Bytes(content)) if signatures > 0 =>
            if signatures > maxSignatures then Left(Rejected.TooManySignatures)
            else
              val sigs = List.fill(signatures)(Cbor.read(r))
              r.end()
              sigs
                .foldRight(Option(List.empty[(Int, Option[Bytes], Array[Byte], Array[Byte])]))((s, acc) =>
                  acc.flatMap(xs => entry(s).map(_ :: xs))
                )
                .map(es => Message(p, Bytes(content), es))
                .toRight(Rejected.Malformed)
          case _ => Left(Rejected.Malformed)
        end match
      }
      .fold(_ => Left(Rejected.Malformed), identity)
  end parse
end CoseSign

/** Signed update metadata on TUF's model (TUF 1.0.37), for a program that updates in the field. A
  * root names keys, each with its algorithm, and roles, each a set of the root's keys and a
  * threshold; the role "root" signs a root and its successor, and every other role's metadata is
  * signed by a threshold of its own keys. The form is COSE_Sign over a deterministic CBOR body.
  * What a role's payload says - a manifest, a model list, rows - and what the consumer accepts are
  * the consumer's.
  */
object Update:
  /** A key the root trusts, its algorithm named: a signature under it counts only under that
    * algorithm.
    */
  final case class Key private[Update] (alg: CoseAlg[?], key: ImportedPublicKey)
  object Key:
    /** A key and the algorithm it signs under: an algorithm that does not fit the key is a compile
      * error, never a root that units refuse.
      */
    def of[A <: SignatureAlgorithm](alg: CoseAlg[A], key: PublicKey[A]): Key = Key(alg, alg.lift(key))
    extension (k: Key)
      /** The key's id: the SHA-256 of its SubjectPublicKeyInfo, computed here, never taken from
        * data.
        */
      def id(using Hashing[SHA256]): Digest[SHA256] = SHA256.digest(k.key.spki.toSlice)

  /** A role: the ids of the root's keys that sign for it, and how many distinct ones must. */
  final case class Role(keys: List[Digest[SHA256]], threshold: Int) derives CanEqual
  final case class Root(version: Long, expires: Instant, keys: List[Key], roles: Map[String, Role])

  /** A role's metadata. `payload` is the consumer's content. */
  final case class Metadata(role: String, version: Long, expires: Instant, payload: Bytes) derives CanEqual

  /** A root this program trusts. `bytes` is what the consumer persists and trusts again at start:
    * every root from the first trusted to this one, each as signed, so a set an earlier root's key
    * signed is told from a damaged one.
    */
  final class Trusted private[Update] (val root: Root, private[Update] val earlier: List[Root], chain: List[Array[Byte]]):
    val bytes: Bytes = Bytes(Cbor.encode(Cbor.Item.Arr(chain.map(Cbor.Item.Bytes(_)))))
    private[Update] def next(root: Root, signed: Array[Byte]): Trusted = Trusted(root, earlier :+ this.root, chain :+ signed)

  private val rootType = "root"

  private def body(root: Root): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Map(
        List(
          Cbor.Item.Int(1) -> Cbor.Item.Text(rootType),
          Cbor.Item.Int(2) -> Cbor.Item.Int(root.version),
          Cbor.Item.Int(3) -> Cbor.Item.Int(root.expires.seconds),
          Cbor.Item.Int(4) -> Cbor.Item.Arr(
            root.keys.map(k => Cbor.Item.Arr(List(Cbor.Item.Int(k.alg.id.toLong), Cbor.Item.Bytes(k.key.spki.toSlice.toArray))))
          ),
          Cbor.Item.Int(5) -> Cbor.Item.Map(
            root.roles.toList.map((name, r) =>
              Cbor.Item.Text(name) -> Cbor.Item.Arr(
                List(Cbor.Item.Arr(r.keys.map(d => Cbor.Item.Bytes(d.toSlice.toArray))), Cbor.Item.Int(r.threshold.toLong))
              )
            )
          )
        )
      )
    )
  private def body(m: Metadata): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Map(
        List(
          Cbor.Item.Int(1) -> Cbor.Item.Text(m.role),
          Cbor.Item.Int(2) -> Cbor.Item.Int(m.version),
          Cbor.Item.Int(3) -> Cbor.Item.Int(m.expires.seconds),
          Cbor.Item.Int(4) -> Cbor.Item.Bytes(m.payload.toArray)
        )
      )
    )

  // A key is read through the platform's table, which holds a family only where the platform verifies it: a family
  // it lacks (secp256k1 on the JDK) is UnsupportedAlgorithm, so a root naming one is refused and the organisation
  // ships the verifier first.
  private def keyOf(alg: Long, spki: Array[Byte]): Either[Rejected, Key] =
    CoseAlg.of(alg.toInt).toRight(Rejected.UnsupportedAlgorithm).flatMap { a =>
      ImportedPublicKey
        .parse(ImportedPublicKey)(SPKI(Slice.of(spki)))
        .left
        .map {
          case InvalidKey.Unsupported => Rejected.UnsupportedAlgorithm
          case _                      => Rejected.Malformed
        }
        .flatMap { k =>
          val fits = (a, k) match
            case (CoseAlg.Ed25519 | CoseAlg.EdDSA, ImportedPublicKey.Ed25519(_))                           => true
            case (CoseAlg.ES256, ImportedPublicKey.P256(_))                                                => true
            case (CoseAlg.ES384, ImportedPublicKey.P384(_))                                                => true
            case (CoseAlg.ES512, ImportedPublicKey.P521(_))                                                => true
            case (CoseAlg.ES256K, ImportedPublicKey.Secp256k1(_))                                          => true
            case (CoseAlg.PS256 | CoseAlg.PS384 | CoseAlg.PS512 | CoseAlg.RS256, ImportedPublicKey.RSA(_)) => true
            case (CoseAlg.MLDSA44, ImportedPublicKey.MLDSA44(_))                                           => true
            case (CoseAlg.MLDSA65, ImportedPublicKey.MLDSA65(_))                                           => true
            case (CoseAlg.MLDSA87, ImportedPublicKey.MLDSA87(_))                                           => true
            case _                                                                                         => false
          if !fits then Left(Rejected.Malformed) else Right(Key(a, k))
        }
    }

  private def rootOf(payload: Bytes)(using Hashing[SHA256]): Either[Rejected, Root] =
    def roleOf(item: Cbor.Item): Option[Role] = item match
      case Cbor.Item.Arr(List(Cbor.Item.Arr(ids), Cbor.Item.Int(t))) =>
        ids
          .foldRight(Option(List.empty[Digest[SHA256]])) {
            case (Cbor.Item.Bytes(d), acc) => acc.flatMap(xs => Digest.parse(SHA256)(Slice.of(d)).toOption.map(_ :: xs))
            case (_, _)                    => None
          }
          .filter(_.nonEmpty)
          .filter(xs => t >= 1 && t <= xs.size && distinct(xs))
          .map(Role(_, t.toInt))
      case _ => None
    Cbor.decode(payload.toSlice).filter(_.at(1).contains(Cbor.Item.Text(rootType))).toRight(Rejected.Malformed).flatMap { m =>
      for
        version <- m.int(2).filter(_ >= 1).toRight(Rejected.Malformed)
        expires <- m.int(3).toRight(Rejected.Malformed)
        keyItems <- m.at(4).collect { case Cbor.Item.Arr(xs) => xs }.toRight(Rejected.Malformed)
        keys <- keyItems.foldRight[Either[Rejected, List[Key]]](Right(Nil)) {
                  case (Cbor.Item.Arr(List(Cbor.Item.Int(a), Cbor.Item.Bytes(spki))), acc) => acc.flatMap(xs => keyOf(a, spki).map(_ :: xs))
                  case (_, _)                                                              => Left(Rejected.Malformed)
                }
        roleItems <- m.at(5).collect { case Cbor.Item.Map(es) => es }.toRight(Rejected.Malformed)
        roles <- roleItems.foldRight[Either[Rejected, Map[String, Role]]](Right(scala.collection.immutable.TreeMap.empty)) {
                   case ((Cbor.Item.Text(name), r), acc) =>
                     acc.flatMap(xs => roleOf(r).toRight(Rejected.Malformed).map(role => xs + (name -> role)))
                   case (_, _) => Left(Rejected.Malformed)
                 }
        ids = keys.map(_.id)
        known = scala.collection.immutable.TreeSet.from(ids.map(_.hex))
        _ <- Either.cond(distinct(ids) && roles.values.forall(_.keys.forall(d => known.contains(d.hex))) && roles.contains(rootType),
                         (),
                         Rejected.Malformed
             )
      yield Root(version, Instant.seconds(expires), keys, roles)
    }
  end rootOf

  private def metadataOf(payload: Bytes): Either[Rejected, Metadata] =
    Cbor.decode(payload.toSlice).toRight(Rejected.Malformed).flatMap { m =>
      (m.at(1), m.int(2), m.int(3), m.bytes(4)) match
        case (Some(Cbor.Item.Text(role)), Some(v), Some(e), Some(p)) if role != rootType && v >= 1 =>
          Right(Metadata(role, v, Instant.seconds(e), Bytes(p)))
        case _ => Left(Rejected.Malformed)
    }

  // Key ids are held as hex in ordered sets: no check over data rests on a hash the data chooses.
  private def distinct(ids: List[Digest[SHA256]]): Boolean = scala.collection.immutable.TreeSet.from(ids.map(_.hex)).size == ids.size

  // The distinct keys of `role` whose signatures verify, each counted once (TUF 1.0.37 5.3.4). A signature counts for
  // a key under an algorithm `listings` gives it - today's listing for a newer set or a root, and for a set already
  // installed any a trusted root gave it - and for nothing under another, by a key outside the
  // role, or failing. Each key is tried once under each such algorithm, at the first entry naming it under that
  // algorithm: a later one is never verified, so a message's signatures cost at most one verification per key and
  // listed algorithm, each to-be-signed built where it is verified.
  private def signers(message: CoseSign.Message, role: Role, keys: List[Key], listings: Key => List[Key])(using
    Hashing[SHA256],
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Int =
    val roleKeys = keys.map(k => (k, k.id.hex)).filter((_, id) => role.keys.exists(_.hex == id))
    message.signatures.zipWithIndex
      .foldLeft((Set.empty[String], Set.empty[(String, Int)])) { case ((counted, tried), ((alg, kid), i)) =>
        val named = kid.map(id => codec.Hex.encode(id.toSlice))
        roleKeys
          .find((_, id) => named.contains(id))
          .flatMap((k, id) => listings(k).find(_.alg.id == alg).map(f => (f, id)))
          .filter((_, id) => !tried((id, alg)))
          .fold((counted, tried)) { (f, id) =>
            val ok = message.signed(i).exists((_, _, tbs, sig) => verifies(f, tbs, sig))
            (if ok then counted + id else counted, tried + ((id, alg)))
          }
      }
      ._1
      .size
  end signers

  // Today's listing alone: a newer set and a root are held to the algorithm the root names for each key.
  private def today(k: Key): List[Key] = List(k)
  // Every listing a trusted root gave the key - its SPKI the same, its algorithm today's or an earlier root's - for a
  // set already installed, taken under the listing of its day (EdDSA listed again as Ed25519).
  private def everListed(t: Trusted)(k: Key)(using Hashing[SHA256]): List[Key] =
    (k :: t.earlier.flatMap(_.keys).filter(_.id.hex == k.id.hex)).distinctBy(_.alg.id)

  /** The signatures a set or root may carry: a role's threshold, the next root's keys for it across
    * a rotation and co-signers, with headroom (TUF 1.0.37 sets none). Past them `Update` refuses it
    * as `TooManySignatures`, counted before any entry is decoded: whoever carries a set could
    * otherwise append entries each reading costs. COSE_Sign itself is not bounded.
    */
  val maxSignatures = 64
  // A set or root as `Update` reads it: a COSE_Sign of at most `maxSignatures` signatures.
  private def setOf(bytes: Slice[Read]): Either[Rejected, CoseSign.Message] =
    CoseSign.parse(bytes, maxSignatures)

  private def verifies(k: Key, tbs: Slice[Read], sig: Bytes)(using
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Boolean =
    val s = sig.toArray
    (k.alg, k.key) match
      case (a @ (CoseAlg.Ed25519 | CoseAlg.EdDSA), ImportedPublicKey.Ed25519(key)) => key.verify(tbs, Signature.adopt(s), a.scheme).isRight
      case (CoseAlg.ES256, ImportedPublicKey.P256(key))       => key.verify(tbs, Signature.adopt(s), CoseAlg.ES256.scheme).isRight
      case (CoseAlg.ES384, ImportedPublicKey.P384(key))       => key.verify(tbs, Signature.adopt(s), CoseAlg.ES384.scheme).isRight
      case (CoseAlg.ES512, ImportedPublicKey.P521(key))       => key.verify(tbs, Signature.adopt(s), CoseAlg.ES512.scheme).isRight
      case (CoseAlg.ES256K, ImportedPublicKey.Secp256k1(key)) =>
        Signing.secp256k1.exists(g => key.verify(tbs, Signature.adopt(s), CoseAlg.ES256K.scheme)(using g).isRight)
      case (a @ (CoseAlg.PS256 | CoseAlg.PS384 | CoseAlg.PS512 | CoseAlg.RS256), ImportedPublicKey.RSA(key)) =>
        key.verify(tbs, Signature.adopt(s), a.scheme).isRight
      case (CoseAlg.MLDSA44, ImportedPublicKey.MLDSA44(key)) => key.verify(tbs, Signature.adopt(s), CoseAlg.MLDSA44.scheme).isRight
      case (CoseAlg.MLDSA65, ImportedPublicKey.MLDSA65(key)) => key.verify(tbs, Signature.adopt(s), CoseAlg.MLDSA65.scheme).isRight
      case (CoseAlg.MLDSA87, ImportedPublicKey.MLDSA87(key)) => key.verify(tbs, Signature.adopt(s), CoseAlg.MLDSA87.scheme).isRight
      case _                                                 => false
    end match
  end verifies

  private def roleIn(root: Root, name: String): Either[Rejected, Role] = root.roles.get(name).toRight(Rejected.UnknownRole)

  // The keys a root lists for `role`, each with its id as hex.
  private def roleKeys(root: Root, role: String)(using Hashing[SHA256]): List[(Key, String)] =
    root.roles.get(role).toList.flatMap(r => root.keys.map(k => (k, k.id.hex)).filter((_, id) => r.keys.exists(_.hex == id)))

  // The version an installed set binds (TUF 1.0.37 5.3.11). Its signatures are evidence, never a charge: an entry
  // counts for the key of the role it verifies under - by its key id, each key tried once as `signers` tries it, or,
  // where its id names none of the role's keys, over the header kufuli writes for a key of the role (an id the store
  // damaged) - and one that verifies under none, or a second by a key, counts for nothing. A carrier editing the
  // unsigned array can remove the evidence of any signer beyond the keys `admit` counted, so the set binds on those
  // keys and a rotation retiring them releases it, as TUF 5.3.11 releases at a rotation; it strands no unit and
  // releases nothing before a rotation. It binds while a key today's root lists for the role counts, is released where
  // only a key an earlier trusted root listed counts (a rotation shown: TUF 5.3.11's recovery from a fast-forward),
  // and is damaged where none counts, which a set `admit` took - a threshold of keys then current - reaches only
  // through its store.
  private def installedVersion(t: Trusted, installed: Slice[Read], role: String)(using
    Hashing[SHA256],
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Either[Rejected, Option[Long]] =
    val current = roleKeys(t.root, role).map((k, id) => (everListed(t)(k), id, true))
    val retired = t.earlier
      .flatMap(roleKeys(_, role))
      .filterNot((_, id) => current.exists(_._2 == id))
      .distinctBy(_._2)
      .map((k, id) => (everListed(t)(k), id, false))
    for
      _ <- roleIn(t.root, role)
      message <- setOf(installed)
      m <- metadataOf(message.payload)
      _ <- Either.cond(m.role == role, (), Rejected.WrongRole)
      binds <- standing(message, current ++ retired)
    yield Option.when(binds)(m.version)
  end installedVersion

  // Whether a set's signatures show a key today's root lists for the role (true), only one an earlier root listed
  // (false), or none (BadSignature); each key with every listing a trusted root gave it, tried once under each, as
  // `signers` tries it. Attribution over kufuli's header runs only where it decides - no current key counted by its
  // id, then no key at all - so a set its current key signed costs one verification per key of the role, and one no
  // current key signed at most its unattributed entries (63) under the role's keys and their listings. Each
  // to-be-signed is built where it is verified.
  private def standing(message: CoseSign.Message, keys: List[(List[Key], String, Boolean)])(using
    Hashing[SHA256],
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Either[Rejected, Boolean] =
    val tally = message.signatures.zipWithIndex.foldLeft((List.empty[Boolean], List.empty[Int], Set.empty[(String, Int)])) {
      case ((seen, loose, tried), ((alg, kid), i)) =>
        val named = kid.map(id => codec.Hex.encode(id.toSlice))
        keys.find((_, id, _) => named.contains(id)) match
          case None                            => (seen, i :: loose, tried)
          case Some((listings, id, isCurrent)) =>
            listings.find(_.alg.id == alg) match
              case Some(f) if !tried((id, alg)) =>
                val ok = message.signed(i).exists((_, _, tbs, sig) => verifies(f, tbs, sig))
                (if ok then isCurrent :: seen else seen, loose, tried + ((id, alg)))
              case _ => (seen, loose, tried)
    }
    val counted = tally._1
    val unattributed = tally._2
    def attributed(isCurrent: Boolean): Boolean =
      unattributed.exists(i =>
        keys.exists((listings, _, c) =>
          c == isCurrent && listings.exists(f => message.signedUnder(i, signerHeader(f)).exists((tbs, sig) => verifies(f, tbs, sig)))
        )
      )
    if counted.contains(true) || attributed(true) then Right(true)
    else if counted.contains(false) || attributed(false) then Right(false)
    else Left(Rejected.BadSignature)
  end standing

  /** Trusts the root shipped with the program (the first, out of band, signed by a threshold of its
    * own root role), or the `bytes` of a `Trusted` the consumer persisted: its first root so, and
    * each later one as `rotate` follows it. Every key a root names must be one this build verifies.
    */
  def trust(signed: Slice[Read])(using
    Hashing[SHA256],
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Either[Rejected, Trusted] =
    val chain = Cbor.decode(signed) match
      case Some(Cbor.Item.Arr(roots)) =>
        roots
          .foldRight(Option(List.empty[Array[Byte]])) {
            case (Cbor.Item.Bytes(r), acc) => acc.map(r :: _)
            case (_, _)                    => None
          }
          .filter(_.nonEmpty)
      case Some(Cbor.Item.Tag(98, _)) => Some(List(signed.toArray))
      case _                          => None
    chain.toRight(Rejected.Malformed).flatMap { roots =>
      val first = roots.head
      val trusted = for
        message <- setOf(Slice.of(first))
        root <- rootOf(message.payload)
        role <- roleIn(root, rootType)
        _ <- Either.cond(signers(message, role, root.keys, today) >= role.threshold, (), Rejected.BelowThreshold)
      yield Trusted(root, Nil, List(first))
      roots.tail.foldLeft(trusted)((t, next) => t.flatMap(_.rotate(Slice.of(next))))
    }
  end trust

  extension (t: Trusted)
    /** Follows a root rotation (TUF 1.0.37 5.3.4-5.3.5): exactly the next version, signed by a
      * threshold of this root's root role and a threshold of its own; a key whose algorithm this
      * build does not verify refuses it. An intermediate root's expiry does not matter here;
      * `admit` checks the root in force.
      */
    def rotate(next: Slice[Read])(using
      Hashing[SHA256],
      Signing[kufuli.Ed25519],
      Signing[P256],
      Signing[P384],
      Signing[P521],
      Signing[RSA],
      Signing[kufuli.MLDSA44],
      Signing[kufuli.MLDSA65],
      Signing[kufuli.MLDSA87]): Either[Rejected, Trusted] =
      for
        message <- setOf(next)
        oldRole <- roleIn(t.root, rootType)
        // The trusted root's threshold first: the next root's body is read once its holders have signed it, so what an
        // unsigned body costs to read is never paid.
        _ <- Either.cond(signers(message, oldRole, t.root.keys, today) >= oldRole.threshold, (), Rejected.BelowThreshold)
        root <- rootOf(message.payload)
        _ <- Either.cond(root.version == t.root.version + 1, (), Rejected.NotNext)
        newRole <- roleIn(root, rootType)
        _ <- Either.cond(signers(message, newRole, root.keys, today) >= newRole.threshold, (), Rejected.BelowThreshold)
      yield t.next(root, next.toArray)

    /** Takes a newer set: signed by a threshold of `role`'s keys, newer than the set installed, and
      * neither it nor the trusted root expired at `now`. `installed` is the set the consumer holds
      * for `role`, as it persisted it: its version binds while a signature in it by one of today's
      * keys for the role verifies, and is released only by a signature verifying under a key an
      * earlier trusted root listed for the role - the role's keys rotated, a leaked key's
      * fast-forward with them (TUF 1.0.37 5.3.11). Its signatures are evidence, never a charge:
      * each counts for the key it verifies under, by its id or, where its id names none of the
      * role's keys, over the header kufuli writes, and one that verifies under none counts for
      * nothing - so an entry a carrier appends never strands a unit. A set no key of the role
      * verifies is `InstalledInvalid`, never a lost floor. The installed set itself is loaded with
      * `load`, never gated by expiry.
      */
    def admit(signed: Slice[Read], role: String, installed: Option[Slice[Read]], now: Instant)(using
      Hashing[SHA256],
      Signing[kufuli.Ed25519],
      Signing[P256],
      Signing[P384],
      Signing[P521],
      Signing[RSA],
      Signing[kufuli.MLDSA44],
      Signing[kufuli.MLDSA65],
      Signing[kufuli.MLDSA87]): Either[Rejected, Metadata] =
      for
        m <- verified(t, signed, role, today)
        bound <- installed.fold(Right(None))(i => installedVersion(t, i, role).left.map(Rejected.InstalledInvalid(_)))
        _ <- Either.cond(bound.forall(m.version > _), (), Rejected.NotNewer)
        _ <- Either.cond(now.seconds < m.expires.seconds && now.seconds < t.root.expires.seconds, (), Rejected.Expired)
      yield m

    /** Verifies `role`'s metadata under today's keys alone: the set installed, at every start, and
      * the set an update returns to when the newer one fails the consumer's acceptance. Each key
      * counts under any algorithm a trusted root listed it with, as the set was taken under the
      * listing of its day; a newer set `admit` holds to today's. No version or expiry gate.
      */
    def load(signed: Slice[Read], role: String)(using
      Hashing[SHA256],
      Signing[kufuli.Ed25519],
      Signing[P256],
      Signing[P384],
      Signing[P521],
      Signing[RSA],
      Signing[kufuli.MLDSA44],
      Signing[kufuli.MLDSA65],
      Signing[kufuli.MLDSA87]): Either[Rejected, Metadata] =
      verified(t, signed, role, everListed(t))
  end extension

  // `role`'s metadata, signed by a threshold of today's keys for it under `listings`.
  private def verified(t: Trusted, signed: Slice[Read], role: String, listings: Key => List[Key])(using
    Hashing[SHA256],
    Signing[kufuli.Ed25519],
    Signing[P256],
    Signing[P384],
    Signing[P521],
    Signing[RSA],
    Signing[kufuli.MLDSA44],
    Signing[kufuli.MLDSA65],
    Signing[kufuli.MLDSA87]): Either[Rejected, Metadata] =
    for
      r <- roleIn(t.root, role)
      message <- setOf(signed)
      m <- metadataOf(message.payload)
      _ <- Either.cond(m.role == role, (), Rejected.WrongRole)
      _ <- Either.cond(signers(message, r, t.root.keys, listings) >= r.threshold, (), Rejected.BelowThreshold)
    yield m

  // The protected header of `k`'s signature, as kufuli writes it: its algorithm and its key id, nothing else.
  private def signerHeader(k: Key)(using Hashing[SHA256]): Array[Byte] =
    Cbor.encode(
      Cbor.Item.Map(List(Cbor.Item.Int(1) -> Cbor.Item.Int(k.alg.id.toLong), Cbor.Item.Int(4) -> Cbor.Item.Bytes(k.id.toSlice.toArray)))
    )

  /** What is signed, before any key: each signer's to-be-signed names its algorithm and key id in
    * its own protected header, so an offline root key or a holder signs `input(key)` and the
    * signatures are gathered into one message.
    */
  final class Unsigned private[Update] (payload: Array[Byte]):
    private val bodyProtected = Array.emptyByteArray
    def input(key: Key)(using Hashing[SHA256]): Slice[Read] = Slice.of(CoseSign.toBeSigned(bodyProtected, signerHeader(key), payload))

    /** COSE_Sign_Tagged (98) carrying the payload and each signature. */
    def complete(signatures: List[(Key, Bytes)])(using Hashing[SHA256]): Bytes =
      Bytes(
        Cbor.encode(
          Cbor.Item.Tag(
            98,
            Cbor.Item.Arr(
              List(
                Cbor.Item.Bytes(bodyProtected),
                Cbor.Item.Map(Nil),
                Cbor.Item.Bytes(payload),
                Cbor.Item.Arr(
                  signatures.map((k, sig) =>
                    Cbor.Item.Arr(List(Cbor.Item.Bytes(signerHeader(k)), Cbor.Item.Map(Nil), Cbor.Item.Bytes(sig.toArray)))
                  )
                )
              )
            )
          )
        )
      )
  end Unsigned

  /** A root to sign. A role name UTF-8 cannot carry (an unpaired surrogate) is `Malformed`: never
    * signed as other text.
    */
  def prepare(root: Root): Either[boilerplate.codec.Malformed, Unsigned] =
    root.roles.keys
      .foldLeft(Right(()): Either[boilerplate.codec.Malformed, Unit])((acc, name) => acc.flatMap(_ => encodable(name)))
      .map(_ => Unsigned(body(root)))

  /** A role's metadata to sign, refused as `prepare(root)` refuses a role name. The role named root
    * signs roots only.
    */
  def prepare(metadata: Metadata): Either[boilerplate.codec.Malformed, Unsigned] =
    require(metadata.role != rootType, "the role named root signs roots only")
    encodable(metadata.role).map(_ => Unsigned(body(metadata)))
  // boilerplate's refusal of an unpaired surrogate. A name past 2 GiB of UTF-8 cannot sit in one body; the writer raises
  // on it as on any body past an array.
  private def encodable(name: String): Either[boilerplate.codec.Malformed, Unit] = boilerplate.codec.UTF8.encode(name) match
    case Left(m: boilerplate.codec.Malformed) => Left(m)
    case _                                    => Right(())
end Update
