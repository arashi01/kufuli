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

import boilerplate.TypedError

/** The root of kufuli's typed failures. Malformed input to a byte-to-text or framing reader is
  * `boilerplate.codec.Malformed`, not an arm here.
  */
sealed abstract class KufuliError(message: String) extends TypedError(message, None)

/** An AEAD open, an unwrap or a decryption that does not authenticate. Says nothing more. */
case object AuthFailed extends KufuliError("authentication failed")

/** A signature or tag that does not verify. */
case object SignatureRejected extends KufuliError("signature rejected")

/** A record cipher's usage budget is spent: rekey. */
case object BudgetExhausted extends KufuliError("AEAD usage budget exhausted")

/** AES-KW (RFC 3394) takes whole 8-byte blocks; a key of another length needs AES-KWP. */
case object NotWrappable extends KufuliError("key length not a multiple of 8: use AES-KWP")

/** A keyring built or rotated with an id it already holds. */
case object DuplicateKeyId extends KufuliError("keyring ids must be unique")

/** The key is held where its material cannot leave: a non-extractable or platform-held key. */
case object KeyNotExportable extends KufuliError("key material is not exportable from where it is held")

/** Why an import door refused key material. The arm is chosen in shared code from the form the door
  * was handed, never by a back end, so one input yields one arm on every platform.
  */
enum InvalidKey(message: String) extends KufuliError(message):
  case WrongLength(expected: Int, got: Int) extends InvalidKey(s"expected $expected bytes, got $got")
  case Malformed extends InvalidKey("malformed key encoding")
  case NotOnCurve extends InvalidKey("point not on curve")
  case WeakPoint extends InvalidKey("small-order or otherwise weak public point")
  case Unsupported extends InvalidKey("not supported here")
object InvalidKey:
  given CanEqual[InvalidKey, InvalidKey] = CanEqual.derived

/** A back end refused its key encoding; the door that asked maps it to an `InvalidKey` arm. */
private[kufuli] case object Refused extends KufuliError("the back end refused this encoding")
