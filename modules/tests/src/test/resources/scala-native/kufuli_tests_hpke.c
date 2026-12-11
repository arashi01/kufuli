// The suites' own reference for HPKE: aws-lc's EVP_HPKE opens a box kufuli's composition sealed. Linked into the
// test binary only.
#include <stddef.h>
#include <stdint.h>
#include <openssl/hpke.h>

// aead: 1 AES-128-GCM, 2 AES-256-GCM, 3 ChaCha20-Poly1305 (RFC 9180's AEAD ids).
int kufuli_tests_hpke_open(int aead, const uint8_t *sk, size_t sk_len, const uint8_t *enc, size_t enc_len,
                           const uint8_t *info, size_t info_len, const uint8_t *ad, size_t ad_len, const uint8_t *ct,
                           size_t ct_len, uint8_t *out, size_t *out_len, size_t max) {
  EVP_HPKE_KEY key;
  EVP_HPKE_KEY_zero(&key);
  if (!EVP_HPKE_KEY_init(&key, EVP_hpke_x25519_hkdf_sha256(), sk, sk_len)) return 0;
  const EVP_HPKE_AEAD *a = aead == 1 ? EVP_hpke_aes_128_gcm() : aead == 2 ? EVP_hpke_aes_256_gcm() : EVP_hpke_chacha20_poly1305();
  EVP_HPKE_CTX *ctx = EVP_HPKE_CTX_new();
  int ok = ctx != NULL && EVP_HPKE_CTX_setup_recipient(ctx, &key, EVP_hpke_hkdf_sha256(), a, enc, enc_len, info, info_len) &&
           EVP_HPKE_CTX_open(ctx, out, out_len, max, ct, ct_len, ad, ad_len);
  EVP_HPKE_CTX_free(ctx);
  EVP_HPKE_KEY_cleanup(&key);
  return ok;
}
