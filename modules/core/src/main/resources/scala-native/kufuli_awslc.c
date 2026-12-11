// kufuli's Native back end over aws-lc: every entry returns 1 for success and 0 for failure, with
// (pointer, length) pairs throughout, so the Scala side reads one convention whatever aws-lc's own
// call returns. An out-buffer's capacity is the caller's, passed where aws-lc checks it; where none is
// passed, the length is fixed by the algorithm the same call names (a digest, an HMAC tag).
#include <openssl/base.h>

// base.h defines OPENSSL_IS_AWSLC, so an include path that resolved onto stock OpenSSL fails here
// rather than as a cascade of undefined dialect symbols at link.
#ifndef OPENSSL_IS_AWSLC
#error "kufuli requires aws-lc: the OpenSSL include path did not resolve to aws-lc headers"
#endif

#include <stdint.h>
#include <string.h>
#include "kufuli_pages.h"
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/bytestring.h>
#include <openssl/chacha.h>
#include <openssl/cipher.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

// md: 1 SHA-1, 5 MD5, 256/384/512 SHA-2, 3256 SHA3-256, 9256 Keccak-256
static const EVP_MD *kufuli_md(int alg) {
  switch (alg) {
    case 1: return EVP_sha1();
    case 5: return EVP_md5();
    case 256: return EVP_sha256();
    case 384: return EVP_sha384();
    case 512: return EVP_sha512();
    case 3256: return EVP_sha3_256();
    case 9256: return EVP_keccak256();
    default: return NULL;
  }
}

// aead: 1 AES-128-GCM, 2 AES-256-GCM, 3 ChaCha20-Poly1305, 4 XChaCha20-Poly1305, 5 AES-256-GCM-SIV
static const EVP_AEAD *kufuli_aead(int alg) {
  switch (alg) {
    case 1: return EVP_aead_aes_128_gcm();
    case 2: return EVP_aead_aes_256_gcm();
    case 3: return EVP_aead_chacha20_poly1305();
    case 4: return EVP_aead_xchacha20_poly1305();
    case 5: return EVP_aead_aes_256_gcm_siv();
    default: return NULL;
  }
}

int kufuli_random(uint8_t *out, size_t n) { return RAND_bytes(out, n); }

int kufuli_digest(int alg, const uint8_t *in, size_t n, uint8_t *out, unsigned *out_len) {
  const EVP_MD *md = kufuli_md(alg);
  return md != NULL && EVP_Digest(in, n, out, out_len, md, NULL);
}

EVP_MD_CTX *kufuli_hasher_new(int alg) {
  const EVP_MD *md = kufuli_md(alg);
  if (md == NULL) return NULL;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx != NULL && !EVP_DigestInit_ex(ctx, md, NULL)) {
    EVP_MD_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}
int kufuli_hasher_update(EVP_MD_CTX *ctx, const uint8_t *in, size_t n) { return EVP_DigestUpdate(ctx, in, n); }
// The digest of what the hasher has taken so far, leaving it to take more.
int kufuli_hasher_snapshot(const EVP_MD_CTX *ctx, uint8_t *out, unsigned *out_len) {
  EVP_MD_CTX *copy = EVP_MD_CTX_new();
  int ok = copy != NULL && EVP_MD_CTX_copy_ex(copy, ctx) && EVP_DigestFinal_ex(copy, out, out_len);
  EVP_MD_CTX_free(copy);
  return ok;
}
void kufuli_hasher_free(EVP_MD_CTX *ctx) { EVP_MD_CTX_free(ctx); }

int kufuli_hmac(int alg, const uint8_t *key, size_t key_len, const uint8_t *in, size_t n, uint8_t *out, unsigned *out_len) {
  const EVP_MD *md = kufuli_md(alg);
  return md != NULL && HMAC(md, key, key_len, in, n, out, out_len) != NULL;
}

int kufuli_aead_seal(int alg, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                     size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len, size_t max_out) {
  EVP_AEAD_CTX ctx;
  if (!EVP_AEAD_CTX_init(&ctx, kufuli_aead(alg), key, key_len, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL)) return 0;
  int ok = EVP_AEAD_CTX_seal(&ctx, out, out_len, max_out, nonce, nonce_len, in, in_len, ad, ad_len);
  EVP_AEAD_CTX_cleanup(&ctx);
  return ok;
}
int kufuli_aead_open(int alg, const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len, const uint8_t *ad,
                     size_t ad_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len, size_t max_out) {
  EVP_AEAD_CTX ctx;
  if (!EVP_AEAD_CTX_init(&ctx, kufuli_aead(alg), key, key_len, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL)) return 0;
  int ok = EVP_AEAD_CTX_open(&ctx, out, out_len, max_out, nonce, nonce_len, in, in_len, ad, ad_len);
  EVP_AEAD_CTX_cleanup(&ctx);
  return ok;
}

// The record tier's engine: one context for the key's life, so its key schedule is computed once.
EVP_AEAD_CTX *kufuli_aead_ctx_new(int alg, const uint8_t *key, size_t key_len) {
  return EVP_AEAD_CTX_new(kufuli_aead(alg), key, key_len, EVP_AEAD_DEFAULT_TAG_LENGTH);
}
int kufuli_aead_ctx_seal(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len, size_t max_out, const uint8_t *nonce,
                         size_t nonce_len, const uint8_t *in, size_t in_len, const uint8_t *ad, size_t ad_len) {
  return EVP_AEAD_CTX_seal(ctx, out, out_len, max_out, nonce, nonce_len, in, in_len, ad, ad_len);
}
int kufuli_aead_ctx_open(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len, size_t max_out, const uint8_t *nonce,
                         size_t nonce_len, const uint8_t *in, size_t in_len, const uint8_t *ad, size_t ad_len) {
  return EVP_AEAD_CTX_open(ctx, out, out_len, max_out, nonce, nonce_len, in, in_len, ad, ad_len);
}
void kufuli_aead_ctx_free(EVP_AEAD_CTX *ctx) { EVP_AEAD_CTX_free(ctx); }

// kind: 1 Ed25519, 2 X25519, 3 P-256, 4 ML-DSA-65, 5 secp256k1, 6 P-384, 7 P-521, 8 ML-DSA-44, 9 ML-DSA-87,
// 10 ML-KEM-768, 11 ML-KEM-1024
EVP_PKEY *kufuli_keygen(int kind) {
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  int curve = 0, pq = 0, kem = 0;
  switch (kind) {
    case 1: ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL); break;
    case 2: ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); break;
    case 3: curve = NID_X9_62_prime256v1; break;
    case 5: curve = NID_secp256k1; break;
    case 6: curve = NID_secp384r1; break;
    case 7: curve = NID_secp521r1; break;
    case 4: pq = NID_MLDSA65; break;
    case 8: pq = NID_MLDSA44; break;
    case 9: pq = NID_MLDSA87; break;
    case 10: kem = NID_MLKEM768; break;
    case 11: kem = NID_MLKEM1024; break;
    default: return NULL;
  }
  if (curve) ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  if (pq) ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_PQDSA, NULL);
  if (kem) ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
  if (ctx == NULL) goto done;
  if (kem && !EVP_PKEY_CTX_kem_set_params(ctx, kem)) goto done;
  if (!EVP_PKEY_keygen_init(ctx)) goto done;
  if (curve && !EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, curve)) goto done;
  if (pq && !EVP_PKEY_CTX_pqdsa_set_params(ctx, pq)) goto done;
  if (!EVP_PKEY_keygen(ctx, &key)) key = NULL;
done:
  EVP_PKEY_CTX_free(ctx);
  return key;
}

// Each parse takes the whole input: bytes after the key would be a second encoding no peek saw.
EVP_PKEY *kufuli_from_spki(const uint8_t *der, size_t n) {
  CBS cbs;
  CBS_init(&cbs, der, n);
  EVP_PKEY *key = EVP_parse_public_key(&cbs);
  if (key != NULL && CBS_len(&cbs) != 0) {
    EVP_PKEY_free(key);
    return NULL;
  }
  return key;
}
EVP_PKEY *kufuli_from_pkcs8(const uint8_t *der, size_t n) {
  CBS cbs;
  CBS_init(&cbs, der, n);
  EVP_PKEY *key = EVP_parse_private_key(&cbs);
  if (key != NULL && CBS_len(&cbs) != 0) {
    EVP_PKEY_free(key);
    return NULL;
  }
  return key;
}
static int kufuli_marshal(EVP_PKEY *key, int priv, uint8_t **out, size_t *out_len) {
  CBB cbb;
  if (!CBB_init(&cbb, 64)) return 0;
  int ok = priv ? EVP_marshal_private_key(&cbb, key) : EVP_marshal_public_key(&cbb, key);
  if (!ok || !CBB_finish(&cbb, out, out_len)) {
    CBB_cleanup(&cbb);
    return 0;
  }
  return 1;
}
int kufuli_to_spki(EVP_PKEY *key, uint8_t **out, size_t *out_len) { return kufuli_marshal(key, 0, out, out_len); }
int kufuli_to_pkcs8(EVP_PKEY *key, uint8_t **out, size_t *out_len) { return kufuli_marshal(key, 1, out, out_len); }
// The public key of a private one, as a key object of its own.
EVP_PKEY *kufuli_public_of(EVP_PKEY *key) {
  uint8_t *der = NULL;
  size_t len = 0;
  if (!kufuli_marshal(key, 0, &der, &len)) return NULL;
  EVP_PKEY *pub = kufuli_from_spki(der, len);
  OPENSSL_free(der);
  return pub;
}
void kufuli_free(void *p) { OPENSSL_free(p); }
void kufuli_pkey_free(EVP_PKEY *key) { EVP_PKEY_free(key); }

// EdDSA and ML-DSA sign with no digest (md 0); ECDSA with the scheme's.
int kufuli_sign(EVP_PKEY *key, int md, const uint8_t *in, size_t n, uint8_t *out, size_t *out_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx != NULL && EVP_DigestSignInit(ctx, NULL, md ? kufuli_md(md) : NULL, NULL, key) && EVP_DigestSign(ctx, out, out_len, in, n);
  EVP_MD_CTX_free(ctx);
  return ok;
}
int kufuli_verify(EVP_PKEY *key, int md, const uint8_t *in, size_t n, const uint8_t *sig, size_t sig_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx != NULL && EVP_DigestVerifyInit(ctx, NULL, md ? kufuli_md(md) : NULL, NULL, key) && EVP_DigestVerify(ctx, sig, sig_len, in, n);
  EVP_MD_CTX_free(ctx);
  return ok;
}

// X25519 and ECDH over every curve; out_len holds the caller's capacity on entry.
int kufuli_derive(EVP_PKEY *key, EVP_PKEY *peer, uint8_t *out, size_t *out_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  int ok = ctx != NULL && EVP_PKEY_derive_init(ctx) && EVP_PKEY_derive_set_peer(ctx, peer) && EVP_PKEY_derive(ctx, out, out_len);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

// ML-KEM (FIPS 203); each length holds the caller's capacity on entry.
int kufuli_kem_encap(EVP_PKEY *key, uint8_t *ct, size_t *ct_len, uint8_t *ss, size_t *ss_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  int ok = ctx != NULL && EVP_PKEY_encapsulate(ctx, ct, ct_len, ss, ss_len);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}
int kufuli_kem_decap(EVP_PKEY *key, const uint8_t *ct, size_t ct_len, uint8_t *ss, size_t *ss_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  int ok = ctx != NULL && EVP_PKEY_decapsulate(ctx, ss, ss_len, ct, ct_len);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

int kufuli_hkdf_extract(int md, uint8_t *out, size_t *out_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len) {
  return HKDF_extract(out, out_len, kufuli_md(md), ikm, ikm_len, salt, salt_len);
}
int kufuli_hkdf_expand(int md, uint8_t *out, size_t len, const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len) {
  return HKDF_expand(out, len, kufuli_md(md), prk, prk_len, info, info_len);
}
int kufuli_pbkdf2(int md, const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len, uint32_t iterations,
                  uint8_t *out, size_t len) {
  return PKCS5_PBKDF2_HMAC((const char *)password, password_len, salt, salt_len, iterations, kufuli_md(md), len, out);
}

// AES key wrap: RFC 3394 (padded = 0) and RFC 5649 (padded = 1). AES_wrap_key reports a length or -1,
// and takes no capacity, so the capacity is checked here first.
int kufuli_wrap(int padded, const uint8_t *kek, size_t kek_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len,
                size_t max) {
  AES_KEY k;
  if (AES_set_encrypt_key(kek, (unsigned)kek_len * 8, &k) != 0) return 0;
  int ok;
  if (padded) ok = AES_wrap_key_padded(&k, out, out_len, max, in, in_len);
  else {
    int n = in_len + 8 <= max ? AES_wrap_key(&k, NULL, out, in, in_len) : -1;
    ok = n > 0;
    *out_len = ok ? (size_t)n : 0;
  }
  OPENSSL_cleanse(&k, sizeof(k));
  return ok;
}
int kufuli_unwrap(int padded, const uint8_t *kek, size_t kek_len, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len,
                  size_t max) {
  AES_KEY k;
  if (AES_set_decrypt_key(kek, (unsigned)kek_len * 8, &k) != 0) return 0;
  int ok;
  if (padded) ok = AES_unwrap_key_padded(&k, out, out_len, max, in, in_len);
  else {
    int n = in_len >= 16 && in_len - 8 <= max ? AES_unwrap_key(&k, NULL, out, in, in_len) : -1;
    ok = n > 0;
    *out_len = ok ? (size_t)n : 0;
  }
  OPENSSL_cleanse(&k, sizeof(k));
  return ok;
}

EVP_PKEY *kufuli_rsa_keygen(int bits) {
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
  if (ctx == NULL || !EVP_PKEY_keygen_init(ctx) || !EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) || !EVP_PKEY_keygen(ctx, &key)) key = NULL;
  EVP_PKEY_CTX_free(ctx);
  return key;
}
// pss: 0 PKCS#1 v1.5, 1 PSS with the salt as long as the digest (RFC 8017 9.1; JOSE's PS* and JCA's default)
static int kufuli_rsa_setup(EVP_MD_CTX *ctx, int sign, EVP_PKEY *key, int md, int pss) {
  EVP_PKEY_CTX *pctx = NULL;
  int ok = sign ? EVP_DigestSignInit(ctx, &pctx, kufuli_md(md), NULL, key) : EVP_DigestVerifyInit(ctx, &pctx, kufuli_md(md), NULL, key);
  if (ok && pss) ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1);
  return ok;
}
int kufuli_rsa_sign(EVP_PKEY *key, int md, int pss, const uint8_t *in, size_t n, uint8_t *out, size_t *out_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx != NULL && kufuli_rsa_setup(ctx, 1, key, md, pss) && EVP_DigestSign(ctx, out, out_len, in, n);
  EVP_MD_CTX_free(ctx);
  return ok;
}
int kufuli_rsa_verify(EVP_PKEY *key, int md, int pss, const uint8_t *in, size_t n, const uint8_t *sig, size_t sig_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx != NULL && kufuli_rsa_setup(ctx, 0, key, md, pss) && EVP_DigestVerify(ctx, sig, sig_len, in, n);
  EVP_MD_CTX_free(ctx);
  return ok;
}
// padding: 1 PKCS#1 v1.5, 4 OAEP with label hash `md` and MGF1 hash `mgf1`; out_len holds the caller's capacity on
// entry.
int kufuli_rsa_crypt(int encrypt, EVP_PKEY *key, int padding, int md, int mgf1, const uint8_t *in, size_t n, uint8_t *out, size_t *out_len) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  int ok = ctx != NULL && (encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) && EVP_PKEY_CTX_set_rsa_padding(ctx, padding);
  if (ok && padding == RSA_PKCS1_OAEP_PADDING) ok = EVP_PKEY_CTX_set_rsa_oaep_md(ctx, kufuli_md(md)) && EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, kufuli_md(mgf1));
  if (ok) ok = encrypt ? EVP_PKEY_encrypt(ctx, out, out_len, in, n) : EVP_PKEY_decrypt(ctx, out, out_len, in, n);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

// The interop block modes. cipher: 1 AES-128-ECB, 2 AES-256-ECB, 3 AES-256-CBC, 4 AES-256-CFB128, 5 3DES-ECB,
// 6 AES-128-CBC, 7 AES-128-CFB128, each with PKCS#7 padding; CFB is a stream mode here, so its padding is applied by
// the caller, as the JDK's AES/CFB/PKCS5Padding applies it.
static const EVP_CIPHER *kufuli_block_cipher(int c) {
  switch (c) {
    case 1: return EVP_aes_128_ecb();
    case 2: return EVP_aes_256_ecb();
    case 3: return EVP_aes_256_cbc();
    case 4: return EVP_aes_256_cfb128();
    case 6: return EVP_aes_128_cbc();
    case 7: return EVP_aes_128_cfb128();
    default: return EVP_des_ede3_ecb();
  }
}
// out holds at least n plus one block.
int kufuli_block(int encrypt, int c, const uint8_t *key, const uint8_t *iv, const uint8_t *in, size_t n, uint8_t *out,
                 size_t *out_len) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len1 = 0, len2 = 0;
  int ok = ctx != NULL && EVP_CipherInit_ex(ctx, kufuli_block_cipher(c), NULL, key, iv, encrypt) &&
           EVP_CipherUpdate(ctx, out, &len1, in, (int)n) && EVP_CipherFinal_ex(ctx, out + len1, &len2);
  EVP_CIPHER_CTX_free(ctx);
  *out_len = (size_t)(len1 + len2);
  return ok;
}

// QUIC header protection (RFC 9001 5.4), one context per protector: the AES key schedule made once, or the ChaCha20
// key kept. The mask for a 16-byte sample is AES-ECB of the sample, or ChaCha20 at counter = sample[0..4]
// (little-endian) and nonce = sample[4..16] over 5 zero bytes.
typedef struct { int chacha; AES_KEY aes; uint8_t key[32]; } kufuli_hp;

kufuli_hp *kufuli_hp_new(int chacha, const uint8_t *key, size_t key_len) {
  kufuli_hp *hp = OPENSSL_malloc(sizeof(kufuli_hp));
  if (hp == NULL) return NULL;
  memset(hp, 0, sizeof(kufuli_hp));
  hp->chacha = chacha;
  int ok = chacha ? key_len == 32 : AES_set_encrypt_key(key, (unsigned)key_len * 8, &hp->aes) == 0;
  if (chacha && ok) memcpy(hp->key, key, 32);
  if (!ok) {
    OPENSSL_free(hp);
    return NULL;
  }
  return hp;
}

int kufuli_hp_mask(const kufuli_hp *hp, const uint8_t *sample, uint8_t *mask) {
  if (hp->chacha) {
    static const uint8_t zeros[5] = {0};
    uint32_t counter = (uint32_t)sample[0] | (uint32_t)sample[1] << 8 | (uint32_t)sample[2] << 16 | (uint32_t)sample[3] << 24;
    CRYPTO_chacha_20(mask, zeros, 5, hp->key, sample + 4, counter);
    return 1;
  }
  uint8_t block[16];
  AES_encrypt(sample, block, &hp->aes);
  memcpy(mask, block, 5);
  OPENSSL_cleanse(block, sizeof(block));
  return 1;
}

void kufuli_hp_free(kufuli_hp *hp) {
  if (hp == NULL) return;
  OPENSSL_cleanse(hp, sizeof(kufuli_hp));
  OPENSSL_free(hp);
}

// The page sealer: XChaCha20-Poly1305 under one prepared context, each page's nonce drawn fresh and kept in its
// reserve after the tag.
struct kufuli_pages { EVP_AEAD_CTX ctx; };

kufuli_pages *kufuli_pages_new(const uint8_t *key, size_t key_len) {
  kufuli_pages *p = OPENSSL_malloc(sizeof(kufuli_pages));
  if (p == NULL) return NULL;
  if (!EVP_AEAD_CTX_init(&p->ctx, EVP_aead_xchacha20_poly1305(), key, key_len, 16, NULL)) {
    OPENSSL_free(p);
    return NULL;
  }
  return p;
}

void kufuli_pages_free(kufuli_pages *p) {
  if (p == NULL) return;
  EVP_AEAD_CTX_cleanup(&p->ctx);  // erases the key schedule
  OPENSSL_free(p);
}

int kufuli_page_seal(const kufuli_pages *p, uint8_t *page, size_t size, const uint8_t *identity, size_t identity_len) {
  if (size <= KUFULI_PAGE_RESERVE) return 0;
  size_t body = size - KUFULI_PAGE_RESERVE, out_len = 0;
  uint8_t *nonce = page + body + 16;
  if (!RAND_bytes(nonce, 24)) return 0;
  return EVP_AEAD_CTX_seal(&p->ctx, page, &out_len, body + 16, nonce, 24, page, body, identity, identity_len) &&
         out_len == body + 16;
}

int kufuli_page_open(const kufuli_pages *p, uint8_t *page, size_t size, const uint8_t *identity, size_t identity_len) {
  if (size <= KUFULI_PAGE_RESERVE) return 0;
  size_t body = size - KUFULI_PAGE_RESERVE, out_len = 0;
  uint8_t nonce[24];
  memcpy(nonce, page + body + 16, 24);
  // On a refusal aws-lc's open fills the body with zeros, as its header states.
  return EVP_AEAD_CTX_open(&p->ctx, page, &out_len, body, nonce, 24, page, body + 16, identity, identity_len) && out_len == body;
}
