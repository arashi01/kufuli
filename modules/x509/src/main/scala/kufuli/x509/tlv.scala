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
package kufuli.x509

import boilerplate.Read
import boilerplate.Slice
import boilerplate.codec

// The certificate reader's own DER framing: one definite-length TLV at an offset, its length in
// shortest form, of one or two octets, bounded by the buffer.
final private[x509] case class Tlv(contentOff: Int, contentLen: Int, next: Int)

private[x509] object Tlv:
  def read(der: Slice[Read], off: Int, tag: Int): Either[Unit, Tlv] =
    if off + 2 > der.length then Left(())
    else if (der(off) & 0xff) != tag then Left(())
    else
      val l0 = der(off + 1) & 0xff
      val header =
        if l0 < 0x80 then Right((l0, 2))
        else if l0 == 0x81 && off + 3 <= der.length then
          val len = der(off + 2) & 0xff
          if len < 0x80 then Left(()) else Right((len, 3))
        else if l0 == 0x82 && off + 4 <= der.length then
          val len = ((der(off + 2) & 0xff) << 8) | (der(off + 3) & 0xff)
          if len < 0x100 then Left(()) else Right((len, 4))
        else Left(())
      header.flatMap { (len, hdr) =>
        val start = off + hdr
        if start + len > der.length then Left(()) else Right(Tlv(start, len, start + len))
      }
end Tlv

// RFC 7468's CERTIFICATE blocks of a PEM text, in order; text outside the boundaries is skipped.
private[x509] object Pem:
  def certificates(text: String): Either[codec.Malformed, List[Array[Byte]]] =
    val lines = text.linesIterator.map(_.trim).filter(_.nonEmpty).toList
    @scala.annotation.tailrec
    def go(rest: List[String], acc: List[Array[Byte]]): Either[codec.Malformed, List[Array[Byte]]] =
      rest match
        case Nil                                   => Right(acc.reverse)
        case "-----BEGIN CERTIFICATE-----" :: tail =>
          val (body, remainder) = tail.span(_ != "-----END CERTIFICATE-----")
          remainder match
            case _ :: after =>
              codec.Base64.decode(body.mkString) match
                case Right(der) => go(after, der :: acc)
                case Left(e)    => Left(e)
            case Nil => Left(codec.Malformed("a CERTIFICATE block with no end"))
        case _ :: tail => go(tail, acc)
    go(lines, Nil)
  end certificates
end Pem
