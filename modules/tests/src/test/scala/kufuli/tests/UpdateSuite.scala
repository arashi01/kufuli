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
package kufuli.tests

import java.util.concurrent.atomic.AtomicInteger

import scala.collection.immutable.TreeMap
import scala.util.Try

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import world.Instant

import kufuli.*
import kufuli.jose.*
import kufuli.tests.support.*

/** Signed update metadata on TUF's model: trust, rotation, admission and loading. */
class UpdateSuite extends munit.FunSuite:

  private val now = Instant.seconds(1_900_000_000L)
  private val far = Instant.seconds(2_100_000_000L)
  private val past = Instant.seconds(1_800_000_000L)
  private type By = (Update.Key, Slice[Read] => Bytes)
  private def signed(u: Update.Unsigned, by: List[By]): Bytes = u.complete(by.map((k, f) => (k, f(u.input(k)))))
  private val r1 = Ed25519.generate()
  private val r2 = MLDSA65.generate()
  private val rel = P256.generate()
  private val k1 = Update.Key.of(CoseAlg.Ed25519, r1.publicKey)
  private val k2 = Update.Key.of(CoseAlg.MLDSA65, r2.publicKey)
  private val kRel = Update.Key.of(CoseAlg.ES256, rel.publicKey)
  private val byK1: By = (k1, in => r1.privateKey.sign(in).bytes)
  private val byK2: By = (k2, in => r2.privateKey.sign(in).bytes)
  private val byRel: By = (kRel, in => rel.privateKey.sign(in, CoseAlg.ES256.scheme).bytes)
  private val k1AsEdDSA = Update.Key.of(CoseAlg.EdDSA, r1.publicKey)
  private val byK1EdDSA: By = (k1AsEdDSA, in => r1.privateKey.sign(in).bytes)
  private val root1 = Update.Root(
    1,
    far,
    List(k1, k2, kRel),
    Map("root" -> Update.Role(List(k1.id, k2.id), 2), "release" -> Update.Role(List(kRel.id), 1), "models" -> Update.Role(List(kRel.id), 1))
  )
  private val t1 = got(Update.trust(signed(got(Update.prepare(root1)), List(byK1, byK2)).toSlice))
  private def manifest(version: Long, expires: Instant, text: String) =
    Update.Metadata("release", version, expires, Bytes(text.getBytes("UTF-8").nn))
  private def manifestBy(version: Long, by: By) =
    signed(got(Update.prepare(manifest(version, far, s"manifest $version"))), List(by)).toSlice
  private val m1 = signed(got(Update.prepare(manifest(1, far, "manifest 1"))), List(byRel))
  // A rotation: the root role's ML-DSA-65 key moves to ML-DSA-87, and the release key to ML-DSA-87.
  private val r3 = MLDSA87.generate()
  private val rel2 = MLDSA87.generate()
  private val k3 = Update.Key.of(CoseAlg.MLDSA87, r3.publicKey)
  private val kRel2 = Update.Key.of(CoseAlg.MLDSA87, rel2.publicKey)
  private val byK3: By = (k3, in => r3.privateKey.sign(in).bytes)
  private val byRel2: By = (kRel2, in => rel2.privateKey.sign(in).bytes)
  private val root2 =
    Update.Root(2, far, List(k1, k3, kRel2), Map("root" -> Update.Role(List(k1.id, k3.id), 2), "release" -> Update.Role(List(kRel2.id), 1)))
  private val u2 = got(Update.prepare(root2))
  private val t2 = got(t1.rotate(signed(u2, List(byK1, byK2, byK3)).toSlice))
  private val t2Again = got(Update.trust(t2.bytes.toSlice))
  private val stranger = Ed25519.generate()
  private val kStranger = Update.Key.of(CoseAlg.Ed25519, stranger.publicKey)
  private val byStranger: By = (kStranger, in => stranger.privateKey.sign(in).bytes)
  private val u9 = got(Update.prepare(manifest(9, far, "manifest 9")))
  private val installed9 = signed(u9, List(byRel)).toSlice.toArray
  private def admitOver(installed: Array[Byte]) = t1.admit(m1.toSlice, "release", Some(Slice.of(installed)), now)
  private def kidOf(set: Array[Byte], k: Update.Key): Int = set.indexOfSlice(k.id.toSlice.toArray)
  private def flipId(set: Array[Byte], k: Update.Key): Array[Byte] = set.updated(kidOf(set, k) + 5, (set(kidOf(set, k) + 5) ^ 1).toByte)
  // The id's label, 4, three octets before it (`04 58 20`), made 5: the header still reads, naming no key id.
  private def relabelId(set: Array[Byte], k: Update.Key): Array[Byte] = set.updated(kidOf(set, k) - 3, 5.toByte)
  private val overlap9 = signed(u9, List(byRel, byRel2)).toSlice.toArray
  private val m8new = manifestBy(8, byRel2)
  private def over(installed: Array[Byte]) = t2Again.admit(m8new, "release", Some(Slice.of(installed)), now)
  private val m12 = manifestBy(12, byRel)
  private val m10new = manifestBy(10, byRel2)
  private val sig9 = byRel._2(u9.input(kRel))
  private def stuffed(n: Int) = u9.complete((kRel, sig9) :: List.fill(n)((kStranger, Bytes(new Array[Byte](64)))))
  // Root 3 lists a release key as EdDSA; root 4 lists it, and the root key r1, as Ed25519 (RFC 9864).
  private val relEd = Ed25519.generate()
  private val kRelEdDSA = Update.Key.of(CoseAlg.EdDSA, relEd.publicKey)
  private val kRelEd = Update.Key.of(CoseAlg.Ed25519, relEd.publicKey)
  private val byRelEdDSA: By = (kRelEdDSA, in => relEd.privateKey.sign(in).bytes)
  private val byRelEd: By = (kRelEd, in => relEd.privateKey.sign(in).bytes)
  private val root3 = Update.Root(3,
                                  far,
                                  List(k1, k3, kRelEdDSA),
                                  Map("root" -> Update.Role(List(k1.id, k3.id), 2), "release" -> Update.Role(List(kRelEdDSA.id), 1))
  )
  private lazy val t3 = got(t2Again.rotate(signed(got(Update.prepare(root3)), List(byK1, byK3)).toSlice))
  private val root4 = Update.Root(4,
                                  far,
                                  List(k1AsEdDSA, k3, kRelEd),
                                  Map("root" -> Update.Role(List(k1AsEdDSA.id, k3.id), 2), "release" -> Update.Role(List(kRelEd.id), 1))
  )
  private lazy val t4 = got(t3.rotate(signed(got(Update.prepare(root4)), List(byK1, byK1EdDSA, byK3)).toSlice))
  private lazy val v9EdDSA = signed(u9, List(byRelEdDSA)).toSlice
  private def underToday(v: Long) = manifestBy(v, byRelEd)

  test("a root signed by its root role's threshold is trusted, its keys and roles read back") {
    assertEquals(t1.root.version, 1L)
    assertEquals(t1.root.keys.map(k => (k.alg.id, hexOf(k.key.spki.toSlice))), root1.keys.map(k => (k.alg.id, hexOf(k.key.spki.toSlice))))
    assertEquals(t1.root.roles, root1.roles)
  }

  test("a root below its root role's threshold is BelowThreshold, and two signatures by one key count once") {
    assertEquals(Update.trust(signed(got(Update.prepare(root1)), List(byK1)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
    assertEquals(Update.trust(signed(got(Update.prepare(root1)), List(byK1, byK1)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
  }

  test("a signature under another algorithm than the root names for its key counts for nothing") {
    assertEquals(Update.trust(signed(got(Update.prepare(root1)), List(byK1EdDSA, byK2)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
  }

  test("a manifest signed by the release role is admitted whole; the installed one or an older one again is NotNewer") {
    assertEquals(t1.admit(m1.toSlice, "release", None, now), Right(manifest(1, far, "manifest 1")))
    val m2 = signed(got(Update.prepare(manifest(2, far, "manifest 2"))), List(byRel))
    assertEquals(t1.admit(m1.toSlice, "release", Some(m1.toSlice), now), Left(Rejected.NotNewer))
    assertEquals(t1.admit(m1.toSlice, "release", Some(m2.toSlice), now), Left(Rejected.NotNewer))
  }

  test("an expired newer set is not taken, yet loads once installed: expiry gates only taking") {
    val stale = signed(got(Update.prepare(manifest(2, past, "manifest 2"))), List(byRel))
    assertEquals(t1.admit(stale.toSlice, "release", Some(m1.toSlice), now), Left(Rejected.Expired))
    assert(t1.load(stale.toSlice, "release").isRight)
  }

  test("a manifest signed outside its role, presented as another role's, or for a role the root lacks is refused") {
    assertEquals(t1.load(signed(got(Update.prepare(manifest(2, far, "x"))), List(byK1)).toSlice, "release"), Left(Rejected.BelowThreshold))
    assertEquals(t1.load(m1.toSlice, "models"), Left(Rejected.WrongRole))
    assertEquals(t1.load(m1.toSlice, "firmware"), Left(Rejected.UnknownRole))
  }

  test("a manifest whose payload changed under its signature counts no signer") {
    val original = got(Update.prepare(manifest(1, far, "manifest 1"))).input(kRel)
    val swapped = got(Update.prepare(manifest(1, far, "manifest 1, altered")))
      .complete(List(kRel -> rel.privateKey.sign(original, CoseAlg.ES256.scheme).bytes))
    assertEquals(t1.load(swapped.toSlice, "release"), Left(Rejected.BelowThreshold))
  }

  test("under an expired root nothing newer is taken, and the installed set still loads") {
    val short = got(Update.trust(signed(got(Update.prepare(root1.copy(expires = past))), List(byK1, byK2)).toSlice))
    assertEquals(short.admit(m1.toSlice, "release", None, now), Left(Rejected.Expired))
    assert(short.load(m1.toSlice, "release").isRight)
  }

  test("a rotation is followed only when a threshold of the old root and of the new signed it") {
    assertEquals(t2.root.version, 2L)
    assertEquals(t1.rotate(signed(u2, List(byK1, byK2)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
    assertEquals(t1.rotate(signed(u2, List(byK1, byK3)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
  }

  test("a rotation is followed once: offered again it is NotNext, and so is a skipped version") {
    assertEquals(t2.rotate(signed(u2, List(byK1, byK2, byK3)).toSlice).map(_ => ()), Left(Rejected.NotNext))
    assertEquals(t1.rotate(signed(got(Update.prepare(root2.copy(version = 3))), List(byK1, byK2, byK3)).toSlice).map(_ => ()),
                 Left(Rejected.NotNext)
    )
  }

  test("after the rotation the retired release key signs nothing and the new key does") {
    val m2 = got(Update.prepare(manifest(2, far, "manifest 2")))
    assertEquals(t2.admit(signed(m2, List(byRel)).toSlice, "release", Some(m1.toSlice), now), Left(Rejected.BelowThreshold))
    assert(t2.admit(signed(m2, List(byRel2)).toSlice, "release", Some(m1.toSlice), now).isRight)
  }

  test("a version a leaked key fast-forwarded binds until the role's keys rotate, then the new key's next set is taken") {
    val fast = signed(got(Update.prepare(manifest(Long.MaxValue, far, "the leaked key's"))), List(byRel))
    val next3 = got(Update.prepare(manifest(3, far, "manifest 3")))
    assert(t1.admit(fast.toSlice, "release", Some(m1.toSlice), now).isRight)
    assertEquals(t1.admit(signed(next3, List(byRel)).toSlice, "release", Some(fast.toSlice), now), Left(Rejected.NotNewer))
    assertEquals(t2.admit(signed(next3, List(byRel2)).toSlice, "release", Some(fast.toSlice), now).map(_.version), Right(3L))
    assertEquals(t2Again.admit(signed(next3, List(byRel2)).toSlice, "release", Some(fast.toSlice), now).map(_.version), Right(3L))
  }

  test("the set a rollback would return to, signed by the retired key, is refused under today's keys") {
    assertEquals(t2.load(m1.toSlice, "release"), Left(Rejected.BelowThreshold))
  }

  test("an older manifest over an installed set that does not verify is InstalledInvalid, never taken") {
    val modelsAt9 =
      signed(got(Update.prepare(Update.Metadata("models", 9, far, Bytes("model 9".getBytes("UTF-8").nn)))), List(byRel)).toSlice.toArray
    assertEquals(admitOver(installed9), Left(Rejected.NotNewer))
    assertEquals(admitOver(installed9.dropRight(1)), Left(Rejected.InstalledInvalid(Rejected.Malformed)))
    assertEquals(admitOver(installed9.updated(installed9.length - 1, (installed9.last ^ 1).toByte)),
                 Left(Rejected.InstalledInvalid(Rejected.BadSignature))
    )
    assertEquals(admitOver(modelsAt9), Left(Rejected.InstalledInvalid(Rejected.WrongRole)))
    assertEquals(admitOver(Array[Byte](1, 2, 3)), Left(Rejected.InstalledInvalid(Rejected.Malformed)))
  }

  test("the rotated root, persisted and trusted again at start, is the same root") {
    assertEquals(t2Again.root.version, 2L)
    assertEquals(t2Again.root.roles, root2.roles)
  }

  test("a role name holding an unpaired surrogate is Malformed at prepare for a root and a manifest, never a raise") {
    val lone = "models\uD800"
    val refused = Some(boilerplate.codec.Malformed("unpaired surrogate at index 6"))
    assertEquals(Try(Update.prepare(Update.Metadata(lone, 1, far, Bytes(Array[Byte](1))))).toOption.flatMap(_.left.toOption), refused)
    val loneRoot = root1.copy(roles = root1.roles + (lone -> Update.Role(List(kRel.id), 1)))
    assertEquals(Try(Update.prepare(loneRoot)).toOption.flatMap(_.left.toOption), refused)
  }

  test("a role name with a paired surrogate is signed, trusted and admitted under its own name") {
    val paired = "modèles 😀"
    val tPaired = got(
      Update.trust(
        signed(got(Update.prepare(root1.copy(roles = root1.roles + (paired -> Update.Role(List(kRel.id), 1))))), List(byK1, byK2)).toSlice
      )
    )
    val mPaired = signed(got(Update.prepare(Update.Metadata(paired, 1, far, Bytes(Array[Byte](7))))), List(byRel))
    assert(tPaired.root.roles.contains(paired))
    assertEquals(tPaired.admit(mPaired.toSlice, paired, None, now).map(_.role), Right(paired))
  }

  test("the CBOR writer raises on an unpaired surrogate rather than write other text, and writes a paired one as UTF-8") {
    assert(Try(JoseProbe.encodeText("models\uD800")).isFailure)
    assertEquals(hexOf(Slice.of(JoseProbe.encodeText("modèles 😀"))), "6d6d6f64c3a86c657320f09f9880")
  }

  test("an installed set whose key id has one bit flipped reads as its undamaged form, never as a rotation") {
    val flipped = flipId(installed9, kRel)
    assert(kidOf(installed9, kRel) > 0)
    assertEquals(admitOver(flipped), Left(Rejected.NotNewer))
    // On the persisted chain of roots, the retired key's set releases, its key id damaged in store or not.
    val next3 = signed(got(Update.prepare(manifest(3, far, "manifest 3"))), List(byRel2)).toSlice
    assertEquals(t2Again.admit(next3, "release", Some(Slice.of(flipped)), now).map(_.version), Right(3L))
  }

  test("an installed set also signed by a key outside the role binds as signed: newer is taken over it, older is NotNewer") {
    val m11 = manifestBy(11, byRel)
    List(byStranger, byK1, byRel2).foreach { extra =>
      val coSigned = signed(u9, List(byRel, extra)).toSlice
      assertEquals(t1.admit(m11, "release", Some(coSigned), now).map(_.version), Right(11L))
      assertEquals(t1.admit(m1.toSlice, "release", Some(coSigned), now), Left(Rejected.NotNewer))
    }
  }

  test("a set several role keys signed, one signature's key id damaged in store, keeps its floor as undamaged") {
    assert(kidOf(overlap9, kRel2) > 0 && overlap9(kidOf(overlap9, kRel2) - 3) == 4.toByte)
    assertEquals(over(overlap9), Left(Rejected.NotNewer))
    assertEquals(over(flipId(overlap9, kRel2)), Left(Rejected.NotNewer))
    assertEquals(over(relabelId(overlap9, kRel2)), Left(Rejected.NotNewer))
    assertEquals(over(flipId(overlap9, kRel)), Left(Rejected.NotNewer))
    assertEquals(over(signed(u9, List(byRel, byStranger)).toSlice.toArray).map(_.version), Right(8L))
  }

  test("an entry a carrier appends or rewrites in a set's unsigned array strands no unit") {
    val u11 = got(Update.prepare(manifest(11, far, "manifest 11")))
    val sig11 = byRel._2(u11.input(kRel))
    val copied11 = u11.complete(List((kRel, sig11), (kStranger, sig11)))
    val junked11 = u11.complete(List((kRel, sig11), (kRel, Bytes(new Array[Byte](64)))))
    List(copied11, junked11).foreach { set =>
      assertEquals(t1.admit(set.toSlice, "release", Some(Slice.of(installed9)), now).map(_.version), Right(11L))
      assertEquals(t1.admit(m12, "release", Some(set.toSlice), now).map(_.version), Right(12L))
    }
    val rewritten9 = relabelId(overlap9, kRel2)
    assertEquals(t1.admit(m1.toSlice, "release", Some(Slice.of(rewritten9)), now), Left(Rejected.NotNewer))
    assertEquals(t2Again.admit(m10new, "release", Some(Slice.of(rewritten9)), now).map(_.version), Right(10L))
    assertEquals(over(rewritten9), Left(Rejected.NotNewer))
    val junkedRetired9 = u9.complete(List((kRel2, byRel2._2(u9.input(kRel2))), (kRel, Bytes(new Array[Byte](64))))).toSlice.toArray
    assertEquals(t2Again.admit(m10new, "release", Some(Slice.of(junkedRetired9)), now).map(_.version), Right(10L))
    assertEquals(over(junkedRetired9), Left(Rejected.NotNewer))
  }

  test("a set of 64 signatures is read and one of 65 is TooManySignatures, newer or installed") {
    assertEquals(t2Again.admit(m10new, "release", Some(stuffed(63).toSlice), now).map(_.version), Right(10L))
    assertEquals(t1.admit(stuffed(63).toSlice, "release", Some(Slice.of(installed9)), now), Left(Rejected.NotNewer))
    assertEquals(t1.admit(stuffed(64).toSlice, "release", None, now), Left(Rejected.TooManySignatures))
    assertEquals(t1.admit(m12, "release", Some(stuffed(64).toSlice), now), Left(Rejected.InstalledInvalid(Rejected.TooManySignatures)))
  }

  test("CoseSign itself reads a message of 65 signatures: the bound is Update's") {
    assertEquals(CoseSign.parse(stuffed(64).toSlice).map(_.signatures.size), Right(65))
  }

  test("an installed set its current key signed, 63 entries appended, costs one verification beside the newer set's") {
    val verifications = AtomicInteger(0)
    val platform = summon[Signing[P256]]
    val admitted = locally {
      given Signing[P256] = Probe.countingSigning[P256](verifications, platform)
      t1.admit(m12, "release", Some(stuffed(63).toSlice), now)
    }
    assertEquals(admitted.map(_.version), Right(12L))
    assertEquals(verifications.get, 2)
  }

  test("a root that lists its own root key again under another algorithm, signed under both, is followed") {
    assertEquals(t4.root.version, 4L)
  }

  test("an installed set signed under its key's earlier listing binds and loads after the root lists the key again") {
    assertEquals(t3.admit(v9EdDSA, "release", None, now).map(_.version), Right(9L))
    assertEquals(t4.admit(underToday(10), "release", Some(v9EdDSA), now).map(_.version), Right(10L))
    assertEquals(t4.admit(underToday(8), "release", Some(v9EdDSA), now), Left(Rejected.NotNewer))
    assertEquals(t4.load(v9EdDSA, "release").map(_.version), Right(9L))
  }

  test("a newer set signed under its key's earlier listing counts nothing: it is held to today's listing") {
    assertEquals(t4.admit(manifestBy(10, byRelEdDSA), "release", Some(v9EdDSA), now), Left(Rejected.BelowThreshold))
  }

  test("junk under a key's other name ahead of its entry leaves the entry under its listed name to count") {
    val junkAhead9 = u9.complete(List((kRelEd, Bytes(new Array[Byte](64))), (kRelEdDSA, byRelEdDSA._2(u9.input(kRelEdDSA))))).toSlice
    assertEquals(t3.admit(junkAhead9, "release", None, now).map(_.version), Right(9L))
    assertEquals(t4.admit(underToday(10), "release", Some(junkAhead9), now).map(_.version), Right(10L))
    assertEquals(t4.admit(underToday(8), "release", Some(junkAhead9), now), Left(Rejected.NotNewer))
  }

  test("a root that lists its own root key again, signed under the key's earlier name alone, is BelowThreshold") {
    assertEquals(t3.rotate(signed(got(Update.prepare(root4)), List(byK1, byK3)).toSlice).map(_ => ()), Left(Rejected.BelowThreshold))
  }

  test("a set of 200,000 signatures is TooManySignatures from its array's head, before any entry is read") {
    // 199,999 minimal entries (`83 43a10126 a0 40`) and a last that is no CBOR item, after a tag-98 head and a one-octet
    // payload: a reader past the head would refuse the set as Malformed.
    val crowd = 200000
    val crowded =
      unhex("d8628440a04100" + "9a" + f"$crowd%08x") ++ Array.fill(crowd - 1)(unhex("8343a10126a040")).flatten ++ unhex("ff")
    assertEquals(t1.load(Slice.of(crowded), "release"), Left(Rejected.TooManySignatures))
  }

  test("a next root no trusted root key signed is BelowThreshold before its body is read") {
    assertEquals(t1.rotate(Slice.of(JoseProbe.rootNaming(-999, k1.key.spki.toSlice.toArray))).map(_ => ()), Left(Rejected.BelowThreshold))
  }

  test("a key whose first signature fails is tried no further: a good second signature by it counts nothing") {
    val m10 = got(Update.prepare(manifest(10, far, "manifest 10")))
    val good = rel.privateKey.sign(m10.input(kRel), CoseAlg.ES256.scheme).bytes
    val bad = Bytes(good.toArray.updated(0, (good.toArray(0) ^ 1).toByte))
    assertEquals(t1.load(m10.complete(List(kRel -> bad, kRel -> good)).toSlice, "release"), Left(Rejected.BelowThreshold))
    assert(t1.load(m10.complete(List(kRel -> good)).toSlice, "release").isRight)
  }

  test("a root of 8,192 role names of one String hash is trusted, every role read") {
    val names = (0 until (1 << 13)).map(i => (0 until 13).map(j => if ((i >> j) & 1) == 0 then "Aa" else "BB").mkString)
    val manyRoles = TreeMap.from(names.map(_ -> Update.Role(List(kRel.id), 1)))
    val wide = signed(got(Update.prepare(root1.copy(roles = TreeMap.from(root1.roles) ++ manyRoles))), List(byK1, byK2))
    val started = System.nanoTime()
    val trusted = Update.trust(wide.toSlice)
    println(
      s"a root of ${manyRoles.size + 3} roles, ${manyRoles.size} of one String hash: trusted in ${(System.nanoTime() - started) / 1000000} ms"
    )
    assertEquals(trusted.map(_.root.roles.size), Right(manyRoles.size + 3))
    assert(trusted.exists(_.root.roles.contains(manyRoles.lastKey)))
  }

  test("a root naming ES256K is UnsupportedAlgorithm where secp256k1 is not served, and an unknown algorithm everywhere") {
    val served = !TestPlatform.absentFamilies.contains("Secp256k1")
    val es256k = JoseProbe.rootNaming(CoseAlg.ES256K.id, unhex(Vectors.k256_spki))
    assertEquals(Update.trust(Slice.of(es256k)).map(_ => ()), Left(if served then Rejected.BelowThreshold else Rejected.UnsupportedAlgorithm))
    assertEquals(Update.trust(Slice.of(JoseProbe.rootNaming(-999, k1.key.spki.toSlice.toArray))).map(_ => ()),
                 Left(Rejected.UnsupportedAlgorithm)
    )
  }
end UpdateSuite
