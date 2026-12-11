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

import boilerplate.Read
import boilerplate.Reader
import boilerplate.Slice
import boilerplate.codec

private[jose] object Cbor:
  /** A CBOR data item (RFC 8949) as COSE and the update metadata use it. */
  enum Item:
    case Int(v: Long)
    case Bytes(v: Array[Byte])
    case Text(v: String)
    case Arr(items: List[Item])
    case Map(entries: List[(Item, Item)])
    case Tag(tag: Long, item: Item)
    case Simple(v: scala.Int) // 20 false, 21 true, 22 null
  private val deepest = 16

  // A head (RFC 8949 3): major type, then its argument in the initial byte or the 1, 2, 4 or 8 bytes after it. An
  // argument past a Long, the reserved additional information (28-30) and indefinite lengths (31) are refused.
  private def argument(r: Reader[Read], info: scala.Int): Long = info match
    case i if i < 24 => i.toLong
    case 24          => r.readBE(1)
    case 25          => r.readBE(2)
    case 26          => r.readBE(4)
    case 27          => val v = r.readBE(8); if v < 0 then r.refuse("an argument past a Long"); v
    case _           => r.refuse("reserved additional information or an indefinite length")
  // A count of items or octets the input could hold: each item takes at least one octet.
  private def count(r: Reader[Read], n: Long): scala.Int = if n < 0 || n > r.remaining then r.refuse("a count past the input") else n.toInt

  /** One item, read by boilerplate's `Reader`, which bounds every length to the input. A map naming
    * a label twice, an indefinite length and nesting past 16 levels are refused; text is strict
    * UTF-8.
    */
  private def item(r: Reader[Read], depth: scala.Int): Item = itemFrom(r, r.u8(), depth)
  private def itemFrom(r: Reader[Read], b: scala.Int, depth: scala.Int): Item =
    if depth > deepest then r.refuse("CBOR nested past 16 levels")
    val info = b & 0x1f
    val arg = argument(r, info)
    b >> 5 match
      case 0 => Item.Int(arg)
      case 1 => Item.Int(-1 - arg)
      case 2 => Item.Bytes(r.bytes(count(r, arg)).toArray)
      case 3 => Item.Text(r.text(count(r, arg)))
      case 4 => Item.Arr(List.fill(count(r, arg))(item(r, depth + 1)))
      case 5 =>
        val n = count(r, arg)
        val entries = (0 until n).foldLeft((List.empty[(Item, Item)], scala.collection.immutable.TreeSet.empty[Array[Byte]](using labelOrder))) {
          (acc, _) =>
            val k = item(r, depth + 1)
            val label = encode(k)
            if acc._2.contains(label) then r.refuse("a map naming a label twice")
            ((k, item(r, depth + 1)) :: acc._1, acc._2 + label)
        }
        Item.Map(entries._1.reverse)
      case 6 => Item.Tag(arg, item(r, depth + 1))
      case _ => if info >= 20 && info <= 22 then Item.Simple(info) else r.refuse("a simple value other than false, true or null")
    end match
  end itemFrom

  /** A label's key: the hex of its encoding, compared as text in ordered sets. */
  private[jose] def key(label: Item): String = codec.Hex.encode(Slice.of(encode(label)))

  /** One item read strictly, as `decode` reads one, inside a larger structure. */
  private[jose] def read(r: Reader[Read]): Item = item(r, 0)

  /** As `read`, its initial byte `b` already read. */
  private[jose] def readFrom(r: Reader[Read], b: scala.Int): Item = itemFrom(r, b, 0)

  /** A definite array's or map's length, its head `b` already read, naming major type `major`. */
  private[jose] def length(r: Reader[Read], b: scala.Int, major: scala.Int): scala.Int =
    if b >> 5 != major then r.refuse(s"major type $major expected") else count(r, argument(r, b & 0x1f))

  /** The initial byte of the item tag `tag` encloses, or of the item itself where it has no tag. */
  private[jose] def untagged(r: Reader[Read], tag: Long): scala.Int =
    val b = r.u8()
    if b >> 5 != 6 then b
    else if argument(r, b & 0x1f) != tag then r.refuse(s"a tag other than $tag")
    else r.u8()

  /** A container's items read by `each` from each item's initial byte: `count` of them for a
    * definite length, or to the break for an indefinite one (RFC 8949 3.2.2), its head `b` naming
    * major type `major` (4 or 5).
    */
  private[jose] def container(r: Reader[Read], b: scala.Int, major: scala.Int)(each: scala.Int => Unit): Unit =
    if b >> 5 != major then r.refuse(s"major type $major expected")
    if (b & 0x1f) == 31 then
      @scala.annotation.tailrec
      def loop(): Unit =
        val next = r.u8()
        if next != 0xff then
          each(next); loop()
      loop()
    else (0 until count(r, argument(r, b & 0x1f))).foreach(_ => each(r.u8()))

  /** A byte string's contents, its length definite or indefinite - definite chunks of the same type
    * up to the break (RFC 8949 3.2.3) - its head `b` already read: for a byte string no signature
    * covers in its encoding (RFC 9052 9).
    */
  private[jose] def byteString(r: Reader[Read], b: scala.Int): Array[Byte] =
    if b >> 5 != 2 then r.refuse("a byte string expected")
    if (b & 0x1f) == 31 then
      @scala.annotation.tailrec
      def chunks(acc: List[Array[Byte]]): List[Array[Byte]] =
        val c = r.u8()
        if c == 0xff then acc.reverse
        // A chunk of indefinite length is refused by `argument`, as every indefinite head is.
        else if c >> 5 != 2 then r.refuse("an indefinite byte string's chunk of another type")
        else chunks(r.bytes(count(r, argument(r, c & 0x1f))).toArray :: acc)
      Array.concat(chunks(Nil)*)
    else r.bytes(count(r, argument(r, b & 0x1f))).toArray
  end byteString

  /** One well-formed item of any kind passed over (RFC 8949 Appendix C), nesting bounded as `item`
    * bounds it: what kufuli does not read - a float, an indefinite length, `undefined`, text that
    * is not UTF-8 - is passed over, never a refusal of the structure around it. Ill-formed CBOR is
    * still refused.
    */
  private[jose] def skip(r: Reader[Read]): Unit = skipFrom(r, r.u8(), 0)
  private def skipFrom(r: Reader[Read], b: scala.Int, depth: scala.Int): Unit =
    if depth > deepest then r.refuse("CBOR nested past 16 levels")
    val major = b >> 5
    val info = b & 0x1f
    // An indefinite length's items, each read from its initial byte, up to the break (0xff).
    def toBreak(each: scala.Int => Unit): Unit =
      @scala.annotation.tailrec
      def loop(): Unit =
        val next = r.u8()
        if next != 0xff then
          each(next); loop()
      loop()
    if info == 31 then
      major match
        case 2 | 3 =>
          toBreak(c => if c >> 5 != major || (c & 0x1f) == 31 then r.refuse("an indefinite string's chunk") else skipFrom(r, c, depth + 1))
        case 4 => toBreak(c => skipFrom(r, c, depth + 1))
        case 5 => toBreak { c => skipFrom(r, c, depth + 1); skipFrom(r, r.u8(), depth + 1) }
        case _ => r.refuse("an indefinite length on a type that has none")
    else
      if info >= 28 then r.refuse("reserved additional information")
      val arg = if info < 24 then info.toLong else r.readBE(1 << (info - 24))
      major match
        case 2 | 3 => r.skip(count(r, arg))
        case 4     => (0 until count(r, arg)).foreach(_ => skipFrom(r, r.u8(), depth + 1))
        case 5     => (0 until count(r, arg)).foreach { _ => skipFrom(r, r.u8(), depth + 1); skipFrom(r, r.u8(), depth + 1) }
        case 6     => skipFrom(r, r.u8(), depth + 1)
        case 7     => if info == 24 && arg < 32 then r.refuse("a simple value in two octets below 32")
        case _     => () // an integer, its argument read
    end if
  end skipFrom

  /** Exactly one item, the whole input. */
  def decode(s: Slice[Read]): Option[Item] = Reader
    .parse(s) { r =>
      val i = item(r, 0); r.end(); i
    }
    .toOption

  /** One item at the start of `s`, and the octets it took (a COSE key in a longer structure, as
    * WebAuthn carries one).
    */
  def first(s: Slice[Read]): Option[(Item, scala.Int)] = Reader
    .parse(s) { r =>
      val i = item(r, 0); (i, r.position)
    }
    .toOption

  // RFC 8949 4.2.1's core deterministic encoding: the shortest head, and a map's entries in the bytewise order of
  // their labels' encodings.
  def encode(i: Item): Array[Byte] = i match
    case Item.Int(v)   => if v >= 0 then small(0, v) else small(1, -1 - v)
    case Item.Bytes(b) => small(2, b.length.toLong) ++ b
    case Item.Text(t)  =>
      // boilerplate's encoder, which refuses an unpaired surrogate where the JDK would write '?' into a signed
      // structure. Text reaching here is kufuli's own labels or a role name Update.prepare has already refused or
      // passed, so a refusal is a broken invariant.
      val b = boilerplate.codec.UTF8.encode(t) match
        case Right(s) => s.toArray
        case Left(e) => throw IllegalStateException("CBOR text kufuli did not check: " + String.valueOf(e)) // scalafix:ok DisableSyntax.throw; a broken invariant, raised
      small(3, b.length.toLong) ++ b
    case Item.Arr(xs) => small(4, xs.length.toLong) ++ xs.flatMap(encode)
    case Item.Map(es) =>
      val sorted = es.map((k, v) => (encode(k), encode(v))).sortWith((x, y) => before(x._1, y._1))
      small(5, es.length.toLong) ++ sorted.flatMap((k, v) => k ++ v)
    case Item.Tag(t, x) => small(6, t) ++ encode(x)
    case Item.Simple(v) => Array((0xe0 | v).toByte)
  // A map's labels are held in the bytewise order of their encodings (RFC 8949 4.2.1's), so its duplicate check rests
  // on no hash its labels choose.
  private val labelOrder: Ordering[Array[Byte]] = Ordering.fromLessThan(before)
  private def before(x: Array[Byte], y: Array[Byte]): Boolean =
    val n = math.min(x.length, y.length)
    val i = (0 until n).find(k => x(k) != y(k))
    i.fold(x.length < y.length)(k => (x(k) & 0xff) < (y(k) & 0xff))
  private def small(major: scala.Int, v: Long): Array[Byte] =
    val m = major << 5
    if v < 24 then Array((m | v.toInt).toByte)
    else if v < 0x100 then Array((m | 24).toByte, v.toByte)
    else if v < 0x10000 then Array((m | 25).toByte, (v >> 8).toByte, v.toByte)
    else if v < 0x100000000L then Array((m | 26).toByte, (v >> 24).toByte, (v >> 16).toByte, (v >> 8).toByte, v.toByte)
    else Array((m | 27).toByte) ++ (7 to 0 by -1).map(k => (v >> (8 * k)).toByte)
  val nil: Item = Item.Simple(22)
  extension (m: Item)
    /** A map's value under an integer label. */
    def at(label: Long): Option[Item] = m match
      case Item.Map(es) => es.collectFirst { case (Item.Int(`label`), v) => v }
      case _            => None
    def int(label: Long): Option[Long] = m.at(label).collect { case Item.Int(v) => v }
    def bytes(label: Long): Option[Array[Byte]] = m.at(label).collect { case Item.Bytes(v) => v }
end Cbor

private[jose] object Spki:
  private def hex(s: String): Array[Byte] = codec.Hex.decode(s).fold(_ => Array.emptyByteArray, identity)
  private val ecPrefix: Map[String, Array[Byte]] = Map(
    "P-256" -> hex("3059301306072a8648ce3d020106082a8648ce3d030107034200"),
    "P-384" -> hex("3076301006072a8648ce3d020106052b81040022036200"),
    "P-521" -> hex("30819b301006072a8648ce3d020106052b8104002303818600"),
    "secp256k1" -> hex("3056301006072a8648ce3d020106052b8104000a034200")
  )
  def ec(curve: String, x: Array[Byte], y: Array[Byte]): Option[Array[Byte]] = ecPrefix.get(curve).map(_ ++ Array[Byte](4) ++ x ++ y)
