/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "qcf_shim.h"
#include <stdlib.h>
#include <string.h>
#include "dap_common.h"
#include "dap_enc_key.h"
#include "dap_sign.h"
#include "dap_hash.h"
#include "dap_enc_dilithium.h"
#include "dap_enc_falcon.h"

#define QCF_MAX_MSG (64u * 1024u * 1024u)
#define QCF_MAX_SIG (1u * 1024u * 1024u)
#define QCF_MAX_KEY (64u * 1024u)

struct qcf_key { int alg; dap_enc_key_t *k; };

static int s_inited = 0;

/* Allowlist. SPHINCS+ is deliberately excluded: upstream sphincsplus_check_params()
   indexes s_params[config] with an unchecked, signature-supplied value (finding R0-F4),
   so a crafted signature crashes the verifier. Re-enable only after an upstream fix. */
static int s_key_type(int alg, dap_enc_key_type_t *t) {
  switch (alg) {
    case QCF_ALG_DILITHIUM: *t = DAP_ENC_KEY_TYPE_SIG_DILITHIUM; return 1;
    case QCF_ALG_FALCON: *t = DAP_ENC_KEY_TYPE_SIG_FALCON; return 1;
    default: return 0;
  }
}

/* Zeroing that the compiler may not drop as a dead store. */
static void s_wipe(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

/* Overwrites the private key material DAP holds for this key. Upstream frees Dilithium
   private keys without clearing them (finding R0-F8) and clears Falcon ones with a plain
   memset; both are wiped here before dap_enc_key_delete. */
static void s_wipe_private(qcf_key *key) {
  void *sk = key->k ? key->k->priv_key_data : NULL;
  if (!sk) return;
  if (key->alg == QCF_ALG_DILITHIUM) {
    dilithium_private_key_t *d = sk;
    dilithium_param_t p;
    if (d->data && dilithium_params_init(&p, d->kind)) s_wipe(d->data, p.CRYPTO_SECRETKEYBYTES);
  } else if (key->alg == QCF_ALG_FALCON) {
    falcon_private_key_t *f = sk;
    if (f->data && (f->degree == FALCON_512 || f->degree == FALCON_1024)) s_wipe(f->data, FALCON_PRIVKEY_SIZE(f->degree));
  }
}

/* Exact size and header fields of a serialized key for the one parameter set QLAYER allows:
   Dilithium MODE_1 (what DAP keygen calls DILITHIUM_MAX_SPEED) and Falcon-512, compressed,
   dynamic (DAP defaults). Layouts, native byte order as DAP writes them:
     Dilithium: u64 total | u32 kind | key bytes
     Falcon:    u64 total | u32 degree | u32 kind | u32 type | key bytes
   This runs before any DAP parser: upstream evaluates FALCON_PRIVKEY_SIZE(degree) on the
   unchecked degree field, an out-of-range shift for degree >= 34 (finding R0-F7). */
static int s_serialized_ok(int alg, int is_private, const uint8_t *b, size_t n) {
  uint64_t total;
  uint32_t f[3];
  if (alg == QCF_ALG_DILITHIUM) {
    dilithium_param_t p;
    if (!dilithium_params_init(&p, MODE_1)) return 0;
    size_t body = is_private ? p.CRYPTO_SECRETKEYBYTES : p.CRYPTO_PUBLICKEYBYTES;
    if (n != sizeof total + sizeof f[0] + body) return 0;
    memcpy(&total, b, sizeof total);
    memcpy(&f[0], b + sizeof total, sizeof f[0]);
    return total == (uint64_t)n && f[0] == (uint32_t)MODE_1;
  }
  if (alg == QCF_ALG_FALCON) {
    size_t body = is_private ? FALCON_PRIVKEY_SIZE(FALCON_512) : FALCON_PUBKEY_SIZE(FALCON_512);
    if (n != sizeof total + sizeof f + body) return 0;
    memcpy(&total, b, sizeof total);
    memcpy(f, b + sizeof total, sizeof f);
    return total == (uint64_t)n && f[0] == (uint32_t)FALCON_512 && f[1] == (uint32_t)FALCON_COMPRESSED &&
           f[2] == (uint32_t)FALCON_DYNAMIC;
  }
  return 0;
}

uint32_t qcf_abi_version(void) { return QCF_ABI_VERSION; }

int qcf_init(void) {
  if (s_inited) return QCF_OK;
  if (dap_enc_key_init() != 0) return QCF_ERR_INTERNAL;
  if (dap_sign_init(DAP_SIGN_HASH_TYPE_SHA3) != 0) return QCF_ERR_INTERNAL;
  s_inited = 1;
  return QCF_OK;
}

int qcf_keygen(int alg, qcf_key **out_key) {
  dap_enc_key_type_t t;
  if (!out_key) return QCF_ERR_ARG;
  *out_key = NULL;
  if (!s_inited) return QCF_ERR_INTERNAL;
  if (!s_key_type(alg, &t)) return QCF_ERR_UNSUPPORTED;
  /* No seed: DAP draws from the OS CSPRNG (/dev/urandom). Never deterministic here. */
  dap_enc_key_t *k = dap_enc_key_new_generate(t, NULL, 0, NULL, 0, 0);
  if (!k || !k->priv_key_data || !k->pub_key_data) { if (k) dap_enc_key_delete(k); return QCF_ERR_INTERNAL; }
  qcf_key *h = calloc(1, sizeof(*h));
  if (!h) { dap_enc_key_delete(k); return QCF_ERR_INTERNAL; }
  h->alg = alg; h->k = k; *out_key = h;
  return QCF_OK;
}

void qcf_key_free(qcf_key *key) {
  if (!key) return;
  s_wipe_private(key);
  if (key->k) dap_enc_key_delete(key->k); /* DAP owns and frees key material */
  free(key);
}

int qcf_public_key(const qcf_key *key, uint8_t *out, size_t cap, size_t *out_len) {
  if (!key || !key->k || !out_len) return QCF_ERR_ARG;
  size_t n = 0;
  uint8_t *ser = dap_enc_key_serialize_pub_key(key->k, &n);
  if (!ser || !n) { DAP_DELETE(ser); return QCF_ERR_INTERNAL; }
  *out_len = n;
  if (!out || cap < n) { DAP_DELETE(ser); return QCF_ERR_CAPACITY; }
  memcpy(out, ser, n);
  DAP_DELETE(ser);
  return QCF_OK;
}

int qcf_sign(qcf_key *key, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t cap, size_t *out_len) {
  /* Empty messages are rejected: dap_hash_fast() returns false for size 0 without writing
     its output, so DAP would sign an unhashed buffer (finding R0-F5). */
  if (!key || !key->k || !out_len || !msg || !msg_len || msg_len > QCF_MAX_MSG) return QCF_ERR_ARG;
  dap_sign_t *s = dap_sign_create(key->k, msg, msg_len);
  if (!s) return QCF_ERR_INTERNAL;
  uint64_t n = dap_sign_get_size(s);
  if (!n || n > QCF_MAX_SIG) { DAP_DELETE(s); return QCF_ERR_INTERNAL; }
  *out_len = (size_t)n;
  if (!out || cap < n) { DAP_DELETE(s); return QCF_ERR_CAPACITY; }
  memcpy(out, s, (size_t)n);
  DAP_DELETE(s);
  return QCF_OK;
}

int qcf_verify(int alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
               const uint8_t *expected_pub, size_t expected_pub_len) {
  dap_enc_key_type_t t;
  if (!s_inited) return QCF_ERR_INTERNAL;
  if (!s_key_type(alg, &t)) return QCF_ERR_UNSUPPORTED;
  if (!sig || !expected_pub || !expected_pub_len || !msg || !msg_len || msg_len > QCF_MAX_MSG) return QCF_ERR_ARG; /* R0-F5 */
  if (sig_len <= sizeof(dap_sign_t) || sig_len > QCF_MAX_SIG) return QCF_ERR_MALFORMED;
  /* ABI 3 (finding M6-F2): the expected key comes from the same stranger as the signature,
     and the container must embed exactly these bytes, so checking them here checks both
     copies before dap_sign_verify deserializes the embedded one. Without it a Falcon key
     with degree >= 34 reached the shift of R0-F7 through verification. */
  if (!s_serialized_ok(alg, 0, expected_pub, expected_pub_len)) return QCF_ERR_MALFORMED;
  /* Copy untrusted bytes into our own buffer before DAP reads the packed header. */
  dap_sign_t *s = malloc(sig_len);
  if (!s) return QCF_ERR_INTERNAL;
  memcpy(s, sig, sig_len);
  int rc;
  if (dap_sign_verify_size(s, sig_len)) { rc = QCF_ERR_MALFORMED; goto done; }
  if ((uint64_t)sizeof(dap_sign_t) + s->header.sign_size + s->header.sign_pkey_size != sig_len) { rc = QCF_ERR_MALFORMED; goto done; }
  if (dap_sign_type_to_key_type(s->header.type) != t) { rc = QCF_ERR_MALFORMED; goto done; }
  size_t pk_len = 0;
  uint8_t *pk = dap_sign_get_pkey(s, &pk_len); /* pointer into s, not an allocation */
  if (!pk || pk_len != expected_pub_len || memcmp(pk, expected_pub, pk_len) != 0) { rc = QCF_ERR_KEY_MISMATCH; goto done; }
  /* Canonical-container checks (QLAYER finding R0-F2/F3): DAP does not cover these bytes. */
  if (s->header.padding != 0 || s->header.hash_type != DAP_SIGN_HASH_TYPE_SHA3) { rc = QCF_ERR_MALFORMED; goto done; }
  if (alg == QCF_ALG_DILITHIUM) {
    /* DAP's Dilithium signature buffer ends with a copy of the signed SHA3-256 prehash that
       verification ignores. Require it to equal the actual prehash so the container is unique. */
    dap_hash_fast_t h;
    if (s->header.sign_size < sizeof h) { rc = QCF_ERR_MALFORMED; goto done; }
    if (!dap_hash_fast(msg, msg_len, &h)) { rc = QCF_ERR_INTERNAL; goto done; }
    if (memcmp(sig + sig_len - sizeof h, &h, sizeof h) != 0) { rc = QCF_INVALID; goto done; }
  }
  rc = dap_sign_verify(s, msg, msg_len) == 0 ? QCF_VALID : QCF_INVALID;
done:
  free(s);
  return rc;
}

int qcf_key_export_private(const qcf_key *key, uint8_t *out, size_t cap, size_t *out_len) {
  if (!key || !key->k || !out_len) return QCF_ERR_ARG;
  size_t n = 0;
  uint8_t *ser = dap_enc_key_serialize_priv_key(key->k, &n);
  if (!ser) return QCF_ERR_INTERNAL;
  int rc = QCF_OK;
  if (!n || n > QCF_MAX_KEY || !s_serialized_ok(key->alg, 1, ser, n)) rc = QCF_ERR_INTERNAL;
  else {
    *out_len = n;
    if (!out || cap < n) rc = QCF_ERR_CAPACITY;
    else memcpy(out, ser, n);
  }
  if (n && n <= QCF_MAX_KEY) s_wipe(ser, n);
  DAP_DELETE(ser);
  return rc;
}

/* 1 if the key serializes back to exactly these bytes. */
static int s_same_serialization(dap_enc_key_t *k, int is_private, const uint8_t *b, size_t n) {
  size_t m = 0;
  uint8_t *ser = is_private ? dap_enc_key_serialize_priv_key(k, &m) : dap_enc_key_serialize_pub_key(k, &m);
  if (!ser) return 0;
  int same = m == n && memcmp(ser, b, n) == 0;
  if (is_private && m && m <= QCF_MAX_KEY) s_wipe(ser, m);
  DAP_DELETE(ser);
  return same;
}

int qcf_key_import(int alg, const uint8_t *priv, size_t priv_len, const uint8_t *pub, size_t pub_len,
                   qcf_key **out_key) {
  static const uint8_t probe[] = "QLAYER:KEYSTORE:IMPORT-CHECK:v1";
  dap_enc_key_type_t t;
  if (!out_key) return QCF_ERR_ARG;
  *out_key = NULL;
  if (!s_inited) return QCF_ERR_INTERNAL;
  if (!s_key_type(alg, &t)) return QCF_ERR_UNSUPPORTED;
  if (!priv || !pub) return QCF_ERR_ARG;
  if (!s_serialized_ok(alg, 1, priv, priv_len) || !s_serialized_ok(alg, 0, pub, pub_len)) return QCF_ERR_MALFORMED;
  dap_enc_key_t *k = dap_enc_key_new(t);
  if (!k) return QCF_ERR_INTERNAL;
  qcf_key *h = calloc(1, sizeof(*h));
  if (!h) { dap_enc_key_delete(k); return QCF_ERR_INTERNAL; }
  h->alg = alg; h->k = k;
  int rc = QCF_ERR_MALFORMED;
  uint8_t *sig = NULL;
  if (dap_enc_key_deserialize_priv_key(k, priv, priv_len) != 0 || !k->priv_key_data) goto fail;
  if (dap_enc_key_deserialize_pub_key(k, pub, pub_len) != 0 || !k->pub_key_data) goto fail;
  if (!s_same_serialization(k, 1, priv, priv_len) || !s_same_serialization(k, 0, pub, pub_len)) goto fail;
  /* The two halves must belong together: a signature from the private key has to verify
     under the public key, through the same canonical checks as any other signature. */
  size_t sl = 0;
  sig = malloc(QCF_MAX_KEY);
  if (!sig) { rc = QCF_ERR_INTERNAL; goto fail; }
  rc = qcf_sign(h, probe, sizeof probe - 1, sig, QCF_MAX_KEY, &sl);
  if (rc != QCF_OK) { rc = rc == QCF_ERR_CAPACITY ? QCF_ERR_INTERNAL : QCF_ERR_KEY_MISMATCH; goto fail; }
  rc = qcf_verify(alg, sig, sl, probe, sizeof probe - 1, pub, pub_len);
  if (rc != QCF_VALID) { rc = QCF_ERR_KEY_MISMATCH; goto fail; }
  free(sig);
  *out_key = h;
  return QCF_OK;
fail:
  free(sig);
  qcf_key_free(h);
  return rc;
}
