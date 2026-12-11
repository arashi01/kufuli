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

import boilerplate.Slice

import kufuli.*
import kufuli.tests.support.*

// What a counterparty mandates: each vector was computed apart from kufuli, by OpenSSL, or by RFC 8017's definition
// where this host's crypto policy refuses SHA-1 RSA signing.
class InteropSuite extends munit.FunSuite:

  private val message = hex("616e20696e7465726f70207061796c6f61642c203337206f6374657473206c6f6e672e2e2e")
  private val iv = Slice.of(Array.tabulate[Byte](16)(i => (16 + i).toByte))
  private def ecb[B <: SymmetricAlgorithm](spec: interop.ECBSpec[B], first: Int, expected: String)(using
    interop.ECBSpec[B],
    interop.Blocks): Unit =
    val key = got(SecretKey.of(spec)(Slice.of(Array.tabulate[Byte](spec.keyLength)(i => (first + i).toByte))))
    assertEquals(hexOf(key.encrypt(message).toSlice), expected)
    assertEquals(key.decrypt(hex(expected)).map(same(_, message)), Right(true))
  private def ivMode[B <: SymmetricAlgorithm](spec: interop.IVSpec[B], expected: String)(using interop.IVSpec[B], interop.Blocks): Unit =
    val key = got(SecretKey.of(spec)(Slice.of(Array.tabulate[Byte](spec.keyLength)(_.toByte))))
    assertEquals(key.encrypt(iv, message).map(b => hexOf(b.toSlice)), Right(expected))
    assertEquals(key.decrypt(iv, hex(expected)).map(same(_, message)), Right(true))
  private val bigRsa = got(PrivateKey.parse(RSA)(PKCS8(Slice.of(got(boilerplate.codec.Base64.decode(BigRsa.pkcs8Base64))))))

  test("AES-128 and AES-256 in ECB, and three-key TDEA in ECB, are OpenSSL's vectors both ways, PKCS#7 padded") {
    ecb(interop.AES128ECB, 0, "7644d04fc360b1b69df86c9367d0c0d485376170a24374824747226ab7b5be1f018a652597b09174f5bb1c4c5eaa8537")
    ecb(interop.AES256ECB, 0, "0d9642e13125b54c2d3a2cf8c19b72c9dcdb03bad19722353f1254d20105a3a7513fd02d4443d3fec34a899db8388492")
    ecb(interop.TDEA, 1, "6dd6506543b1918c55e15283dc5f381e65a71b1705f3eb971921e957b9fb14a8cddde66af438afe5")
  }

  test("AES-128 and AES-256 in CBC and CFB under the format's IV are OpenSSL's vectors both ways, CFB padded as the JDK pads it") {
    ivMode(interop.AES128CBC, "f29faba05becbaea5a5b9c17f11ac1d3000866f9be7a90d549290134eb7c72c9ea256e444df662916d8e78bb04dc87bd")
    ivMode(interop.AES256CBC, "42a4096508f1f48d153ba691e13ab4b0eb1102ff3b7591354a295eb75905a7d97d6b28420e8affcd5cddef38bdd170ad")
    ivMode(interop.AES128CFB, "6690cf1d8fa1661cff7ece61efedfefc64fcc6929757cc6c5dff405dc97d3763b901abf5efa23ac90eaadef0c69e37ee")
    ivMode(interop.AES256CFB, "88adcfe3dc4036949f04bca6579ec4e176469cbe572463fb74e8c6d0b0eeed934a662968919636235d18f31ff5e8aca6")
  }

  test("an IV of another length than the mode's is refused before the cipher runs, both ways") {
    val key = got(SecretKey.of(interop.AES256CBC)(Slice.of(new Array[Byte](32))))
    assert(key.encrypt(Slice.of(new Array[Byte](8)), message).isLeft)
    assert(
      key
        .decrypt(Slice.of(new Array[Byte](17)),
                 hex("42a4096508f1f48d153ba691e13ab4b0eb1102ff3b7591354a295eb75905a7d97d6b28420e8affcd5cddef38bdd170ad")
        )
        .isLeft
    )
  }

  test("a ciphertext whose padding does not check is Malformed and nothing more") {
    val key = got(SecretKey.of(interop.AES256CBC)(Slice.of(Array.tabulate[Byte](32)(_.toByte))))
    val altered = unhex("42a4096508f1f48d153ba691e13ab4b0eb1102ff3b7591354a295eb75905a7d97d6b28420e8affcd5cddef38bdd170ad")
    altered(altered.length - 1) = (altered.last ^ 1).toByte
    assert(key.decrypt(iv, Slice.of(altered)).isLeft)
    val cfb = got(SecretKey.of(interop.AES256CFB)(Slice.of(Array.tabulate[Byte](32)(_.toByte))))
    val cut = unhex("88adcfe3dc4036949f04bca6579ec4e176469cbe572463fb74e8c6d0b0eeed934a662968919636235d18f31ff5e8aca6").dropRight(1)
    assert(cfb.decrypt(iv, Slice.of(cut)).isLeft)
  }

  test("SHA1withRSA signs RFC 8017's PKCS#1 v1.5 signature over SHA-1 under the pinned RSA-8192 key") {
    assertEquals(
      hexOf(bigRsa.sign(bytes("an e-invoice"), interop.SHA1withRSA).bytes.toSlice),
      "626d302d346119c0a7edc292b3a495242204f90b24cc330ac4af6363e35ffc143a60584838ced4b93d0e1815fa3ea484e7bbacd25a99f96c90db4ad2165a55cdf03df3786b454c8a5ed86c5a3a320edddf5f8b33551305e31187315671707070420bdd49c700f3b322653cb7df97f5e6ec84ae2aff3983139242ce4745d1232d20104d1d947ed01997dbe7ff6bce0d1db3af8946942965880deb2d663dffb784b531bf7417d071c6a477a45cfb33ce42353c28605eab442b9b82d52251b3aaa3e48bfa04bad364fc54f222ccbc498e0a176b48bbf8ae828b7a89020cf127fae801f5e5139db5b1fcea65039a7716fc55ccabe5c2ffb88231ac07815de55a4f550530bed76d7ac1d6dab5a0e6130d3f2f25e03d545c26ff351c5fb2758731cb1420382c06547b4d7787145a14cfd0edc9cdbe6ea71a847e2406469231e875b7a9e4974ef3487afbf9af1f4bf3c079b70cf1d47c7c1f965fe7f0fa54c104424f4fb8f606cce392d7bb035057abe4c36ab56d9f4248d56e9874b6e6f9109c6ebd5a31e6a6dc68f1650d9ea25980b99a6827f5647dec4e8e8cefa3227a9e3f0b58a6387ce76c06e773c8a6969221b97358b650f8ea0367dbae9a6d6be37cf8a1e5537d5225a5fdab1b47eac7f817aa80ccf0f319aaaa1413d0481841ee2fadf7680ae7836a187d5d289d076c38842b03df870cdecdd686775c56adfbb2f68f3302c6cca3dca8fb0b583feb0a37535cf9070e69c0e1aab76407d8c608657e90bda3d0d779c1840d4d0eb47ebadcfc8dd385d8ee9c1adfa1b3dc6816998df4ec8b680862aade82f76ea8078de2ee0a2d57ea58a8f30b68efdecb580eb111cd46112282143aa49583549b31d732a69710d48f9f7a3c6b239e7a523a9eab603061ff372bf84cfc2697dd1cca6b4fbf7876bd890ad8012090c795be21d1f9c9145e34bf983aa26e8a52c923d07d88329f341e744dc0fcc80fe3908172403c695eef21363f38cc9be070a81b4e9dc74528c6a8da0cd992a4a42ab6b8ff9c104dd500d8f7b94fc169a5cbb0adf6f7c9bb60ec5d4e82b75bb3d2b7baefd81209b4b64a43cf5a4678b61dc1980395e0cca250a943aabde8adccf9da54c50bc2b99d071cc993823b424dcb50a8905bc4f688993cb02b052e319c67c3862d2374fd5cb80e899c56614e9c018808495db37c43f4f5a43c692ce488d938d5bb6e7478de2cf42565d550f5ed7d056e826c9e041d886f8b2b3bbeeaa21e6250d082e9edb5f4418a0bb75a6ed69f6c5f4f201c32d29006a30c3b611ee1a177eea4a47626298c5675a782f690c9705de361d178a69d070a1a773936253f1ed826c105bd40723bc54ec2c87e152cb9cb4df58a1a8237793293507c2eb0ad1728b19a1ad9240ec2659aa8c401bea56af9ab632da13b64e053d00b9761f7da5182f62767d956b5177de4be26"
    )
  }

  test("OAEP over SHA-1 opens what it seals, and is refused under OAEP over SHA-256") {
    val pair = RSA.generate(RSA.bits(2048))
    val ciphertext = pair.publicKey.encrypt(bytes("an older system's key"), interop.OAEPSHA1)
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, interop.OAEPSHA1).map(same(_, bytes("an older system's key"))), Right(true))
    assertEquals(pair.privateKey.decrypt(ciphertext.toSlice, OAEP(SHA256)).map(_ => ()), Left(AuthFailed))
  }

  test("PKCS#1 v1.5 encryption to a key is RFC 8017's EME-PKCS1-v1_5 block around the message") {
    val pair = RSA.generate(RSA.bits(2048))
    val block = RsaProbe.raw(pair.privateKey, pair.publicKey.encrypt(bytes("initiator password"), interop.PKCS1v15).toSlice.toArray)
    // 0x00 0x02, at least 8 nonzero padding octets, 0x00, the message (RFC 8017 7.2.1).
    val separator = block.indexOf(0.toByte, 2)
    assertEquals(block.length, 256)
    assertEquals((block(0), block(1)), (0.toByte, 2.toByte))
    assert(separator >= 10 && block.slice(2, separator).forall(_ != 0), s"padding ends at ")
    assertEquals(new String(block.drop(separator + 1), "UTF-8"), "initiator password")
  }
end InteropSuite
