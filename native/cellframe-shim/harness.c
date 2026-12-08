/* R0 native harness: positive and negative tests against the real DAP SDK (shim ABI 3). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "qcf_shim.h"
static int fails = 0;
#define CHECK(c, m) do { if (c) printf("ok   %s\n", m); else { printf("FAIL %s\n", m); fails++; } } while (0)
static void run(int alg, const char *name) {
  qcf_key *k = NULL, *k2 = NULL;
  CHECK(qcf_keygen(alg, &k) == QCF_OK && k, name);
  qcf_keygen(alg, &k2);
  static uint8_t pk[1 << 16], pk2[1 << 16], sig[1 << 17];
  size_t pkl = 0, pk2l = 0, sl = 0, need = 0;
  CHECK(qcf_public_key(k, NULL, 0, &need) == QCF_ERR_CAPACITY && need > 0, "capacity query reports size");
  CHECK(qcf_public_key(k, pk, sizeof pk, &pkl) == QCF_OK, "public key export");
  qcf_public_key(k2, pk2, sizeof pk2, &pk2l);
  const uint8_t msg[] = "QLAYER:QLP-001:SIGNED\n{\"test\":1}";
  CHECK(qcf_sign(k, msg, sizeof msg - 1, sig, sizeof sig, &sl) == QCF_OK, "sign");
  printf("     %s pk=%zu bytes, dap_sign container=%zu bytes\n", name, pkl, sl);
  CHECK(qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk, pkl) == QCF_VALID, "verify original");
  uint8_t m2[sizeof msg]; memcpy(m2, msg, sizeof msg); m2[5] ^= 1;
  CHECK(qcf_verify(alg, sig, sl, m2, sizeof msg - 1, pk, pkl) == QCF_INVALID, "modified message rejected");
  CHECK(qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk2, pk2l) == QCF_ERR_KEY_MISMATCH, "wrong expected key rejected");
  uint8_t *bad = malloc(sl); memcpy(bad, sig, sl); bad[sl - 7] ^= 0x40;
  int r = qcf_verify(alg, bad, sl, msg, sizeof msg - 1, pk, pkl);
  CHECK(r == QCF_INVALID, "flipped signature byte rejected");
  CHECK(qcf_verify(alg, sig, sl - 1, msg, sizeof msg - 1, pk, pkl) == QCF_ERR_MALFORMED, "truncated container rejected");
  CHECK(qcf_verify(alg, sig, 4, msg, sizeof msg - 1, pk, pkl) == QCF_ERR_MALFORMED, "tiny container rejected");
  memcpy(bad, sig, sl); { uint32_t big = 0x7fffffff; memcpy(bad + 6, &big, 4); } /* corrupt sign_size field */
  CHECK(qcf_verify(alg, bad, sl, msg, sizeof msg - 1, pk, pkl) == QCF_ERR_MALFORMED, "corrupted size header rejected");
  int other = alg == QCF_ALG_DILITHIUM ? QCF_ALG_FALCON : QCF_ALG_DILITHIUM;
  CHECK(qcf_verify(other, sig, sl, msg, sizeof msg - 1, pk, pkl) == QCF_ERR_MALFORMED, "algorithm confusion rejected");
  size_t sl2 = 0; static uint8_t sigb[1 << 17];
  qcf_sign(k, msg, sizeof msg - 1, sigb, sizeof sigb, &sl2);
  CHECK(qcf_verify(alg, sigb, sl2, msg, sizeof msg - 1, pk, pkl) == QCF_VALID, "second signature verifies");
  free(bad); qcf_key_free(k); qcf_key_free(k2);
}
/* Random corruption fuzz: 1..8 random byte edits per trial; result must never be VALID
   unless the container is unchanged, and must never crash (run under ASan/UBSan). */
static void fuzz(int alg, const char *name) {
  qcf_key *k = NULL; qcf_keygen(alg, &k);
  static uint8_t pk[1 << 16], sig[1 << 17], b[1 << 17]; size_t pkl, sl;
  qcf_public_key(k, pk, sizeof pk, &pkl);
  const uint8_t m[] = "fuzz"; qcf_sign(k, m, 4, sig, sizeof sig, &sl);
  unsigned seed = 12345, valid = 0, n = 4000;
  for (unsigned t = 0; t < n; t++) {
    memcpy(b, sig, sl);
    int edits = 1 + (rand_r(&seed) % 8), changed = 0;
    for (int e = 0; e < edits; e++) { size_t i = rand_r(&seed) % sl; uint8_t v = rand_r(&seed); if (b[i] != v) changed = 1; b[i] = v; }
    size_t len = (rand_r(&seed) % 10 == 0) ? (size_t)(rand_r(&seed) % sl) : sl;
    if (qcf_verify(alg, b, len, m, 4, pk, pkl) == QCF_VALID && (changed || len != sl)) valid++;
  }
  char msg[96]; snprintf(msg, sizeof msg, "%s: %u corrupted containers, none accepted", name, n);
  CHECK(valid == 0, msg);
  qcf_key_free(k);
}
/* ABI 2: private key export/import round trip and negatives (encrypted keystore support). */
static void persist(int alg, const char *name) {
  qcf_key *k = NULL, *k2 = NULL, *imp = NULL;
  qcf_keygen(alg, &k); qcf_keygen(alg, &k2);
  static uint8_t pk[1 << 16], pk2[1 << 16], sk[1 << 16], sk2[1 << 16], sig[1 << 17], t[1 << 16];
  size_t pkl = 0, pk2l = 0, skl = 0, sk2l = 0, sl = 0, need = 0, tl = 0;
  qcf_public_key(k, pk, sizeof pk, &pkl); qcf_public_key(k2, pk2, sizeof pk2, &pk2l);
  CHECK(qcf_key_export_private(k, NULL, 0, &need) == QCF_ERR_CAPACITY && need > 0, "private export: capacity query reports size");
  CHECK(qcf_key_export_private(k, sk, sizeof sk, &skl) == QCF_OK && skl == need, "private export");
  qcf_key_export_private(k2, sk2, sizeof sk2, &sk2l);
  printf("     %s serialized private key=%zu bytes\n", name, skl);
  CHECK(qcf_key_import(alg, sk, skl, pk, pkl, &imp) == QCF_OK && imp, "import");
  const uint8_t msg[] = "QLAYER:QLP-001:SIGNED\n{\"persist\":1}";
  CHECK(qcf_sign(imp, msg, sizeof msg - 1, sig, sizeof sig, &sl) == QCF_OK &&
        qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk, pkl) == QCF_VALID, "imported key signs, original public key verifies");
  CHECK(qcf_public_key(imp, t, sizeof t, &tl) == QCF_OK && tl == pkl && !memcmp(t, pk, pkl), "imported key reports the same public key");
  CHECK(qcf_key_export_private(imp, t, sizeof t, &tl) == QCF_OK && tl == skl && !memcmp(t, sk, skl), "re-export is byte-identical");
  qcf_key_free(imp); imp = NULL;
  CHECK(qcf_key_import(alg, sk, skl, pk2, pk2l, &imp) == QCF_ERR_KEY_MISMATCH && !imp, "private key with another public key rejected");
  CHECK(qcf_key_import(alg, sk2, sk2l, pk, pkl, &imp) == QCF_ERR_KEY_MISMATCH && !imp, "public key with another private key rejected");
  CHECK(qcf_key_import(alg, sk, skl - 1, pk, pkl, &imp) == QCF_ERR_MALFORMED && !imp, "truncated private key rejected");
  CHECK(qcf_key_import(alg, sk, skl, pk, pkl - 1, &imp) == QCF_ERR_MALFORMED && !imp, "truncated public key rejected");
  int other = alg == QCF_ALG_DILITHIUM ? QCF_ALG_FALCON : QCF_ALG_DILITHIUM;
  CHECK(qcf_key_import(other, sk, skl, pk, pkl, &imp) == QCF_ERR_MALFORMED && !imp, "import under the other algorithm rejected");
  CHECK(qcf_key_import(QCF_ALG_SPHINCSPLUS, sk, skl, pk, pkl, &imp) == QCF_ERR_UNSUPPORTED && !imp, "import as sphincsplus unsupported (R0-F4)");
  /* Every bit of both serialized headers: must be refused by the shim's own check, before DAP parses. */
  size_t hdr = alg == QCF_ALG_DILITHIUM ? 12 : 20; unsigned bad = 0;
  for (size_t i = 0; i < hdr; i++) for (int bit = 0; bit < 8; bit++) {
    memcpy(t, sk, skl); t[i] ^= (uint8_t)(1u << bit);
    if (qcf_key_import(alg, t, skl, pk, pkl, &imp) != QCF_ERR_MALFORMED || imp) bad++;
    memcpy(t, pk, pkl); t[i] ^= (uint8_t)(1u << bit);
    if (qcf_key_import(alg, sk, skl, t, pkl, &imp) != QCF_ERR_MALFORMED || imp) bad++;
  }
  CHECK(bad == 0, "every flipped header bit rejected (R0-F7)");
  /* Random corruption of the private key bytes. The import check signs one probe message, so
     it proves the two halves belong together but NOT that the private key is intact: a
     slightly damaged Dilithium key can still produce a verifying probe (some bytes never
     affect verification, others only sometimes). Integrity is the keystore AEAD's job. The
     properties checked here are: no crash or sanitizer report, a consistent result, and
     that qcf_verify never reports VALID for a signature that does not verify. */
  unsigned seed = 777, inconsistent = 0, accepted = 0, flaky = 0, n = 300;
  for (unsigned i = 0; i < n; i++) {
    memcpy(t, sk, skl);
    int edits = 1 + (rand_r(&seed) % 8);
    for (int e = 0; e < edits; e++) t[hdr + rand_r(&seed) % (skl - hdr)] ^= (uint8_t)(1 + rand_r(&seed) % 255);
    int rc = qcf_key_import(alg, t, skl, pk, pkl, &imp);
    if ((rc == QCF_OK) != (imp != NULL)) inconsistent++;
    if (imp) {
      accepted++;
      int sr = qcf_sign(imp, msg, sizeof msg - 1, sig, sizeof sig, &sl);
      int vr = sr == QCF_OK ? qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk, pkl) : QCF_INVALID;
      if (vr != QCF_VALID) flaky++;
      if (vr != QCF_VALID && vr != QCF_INVALID) inconsistent++;
      qcf_key_free(imp); imp = NULL;
    }
  }
  char m[160];
  snprintf(m, sizeof m, "%s: %u corrupted private keys handled without memory errors", name, n);
  CHECK(inconsistent == 0, m);
  printf("     %s: %u of %u corrupted private keys passed the one-probe pair check; %u of those failed a second signature\n",
         name, accepted, n, flaky);
  unsigned pub_ok = 0;
  for (unsigned i = 0; i < n; i++) {
    memcpy(t, pk, pkl);
    t[hdr + rand_r(&seed) % (pkl - hdr)] ^= (uint8_t)(1 + rand_r(&seed) % 255);
    if (qcf_key_import(alg, sk, skl, t, pkl, &imp) == QCF_OK || imp) { pub_ok++; qcf_key_free(imp); imp = NULL; }
  }
  snprintf(m, sizeof m, "%s: %u corrupted public keys, none accepted", name, n);
  CHECK(pub_ok == 0, m);
  qcf_key_free(k); qcf_key_free(k2);
}
/* ABI 3 (finding M6-F2): a verifier gets the public key from a stranger. A parameter field
   changed in both copies of it (the expected key and the one embedded in the container, so
   that they still match) must be refused before any DAP parser reads it. For Falcon the
   field is `degree`, which upstream shifts by before range-checking it (R0-F7); under UBSan
   the unfixed shim stops here with "shift exponent ... is too large". */
static void header_in_verify(int alg, const char *name) {
  qcf_key *k = NULL;
  static uint8_t pk[1 << 16], sig[1 << 17];
  size_t pkl = 0, sl = 0;
  const uint8_t msg[] = "QLAYER:verify:header";
  char m[160];
  CHECK(qcf_keygen(alg, &k) == QCF_OK, name);
  qcf_public_key(k, pk, sizeof pk, &pkl);
  qcf_sign(k, msg, sizeof msg - 1, sig, sizeof sig, &sl);
  uint8_t *embedded = NULL;
  for (size_t i = 0; i + pkl <= sl && !embedded; i++)
    if (memcmp(sig + i, pk, pkl) == 0) embedded = sig + i;
  CHECK(embedded != NULL, "public key found inside the container");
  /* Both encodings: u64 total length, then the u32 parameter field (Dilithium kind, Falcon degree). */
  const uint32_t values[] = {0, 2, 8, 10, 34, 40, 0xffffffffu};
  for (size_t v = 0; embedded && v < sizeof values / sizeof values[0]; v++) {
    uint8_t saved[4];
    memcpy(saved, pk + 8, 4);
    memcpy(pk + 8, &values[v], 4);
    memcpy(embedded + 8, &values[v], 4);
    int rc = qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk, pkl);
    snprintf(m, sizeof m, "%s: parameter field %u in both public key copies refused before DAP reads it (rc %d)", name, values[v], rc);
    CHECK(rc == QCF_ERR_MALFORMED || (memcmp(saved, &values[v], 4) == 0 && rc == QCF_VALID), m);
    memcpy(pk + 8, saved, 4);
    memcpy(embedded + 8, saved, 4);
  }
  CHECK(qcf_verify(alg, sig, sl, msg, sizeof msg - 1, pk, pkl) == QCF_VALID, "restored container verifies");
  qcf_key_free(k);
}
int main(void) {
  CHECK(qcf_abi_version() == QCF_ABI_VERSION, "abi version");
  CHECK(qcf_init() == QCF_OK, "init");
  qcf_key *x = NULL;
  CHECK(qcf_keygen(99, &x) == QCF_ERR_UNSUPPORTED && !x, "unknown algorithm unsupported");
  run(QCF_ALG_DILITHIUM, "dilithium");
  run(QCF_ALG_FALCON, "falcon");
  CHECK(qcf_keygen(QCF_ALG_SPHINCSPLUS, &x) == QCF_ERR_UNSUPPORTED, "sphincsplus disabled (R0-F4)");
  { qcf_key *e = NULL; static uint8_t o[1 << 17]; size_t ol = 0; qcf_keygen(QCF_ALG_DILITHIUM, &e);
    CHECK(qcf_sign(e, (const uint8_t *)"", 0, o, sizeof o, &ol) == QCF_ERR_ARG, "empty message refused (R0-F5)");
    qcf_key_free(e); }
  fuzz(QCF_ALG_DILITHIUM, "dilithium");
  fuzz(QCF_ALG_FALCON, "falcon");
  persist(QCF_ALG_DILITHIUM, "dilithium");
  persist(QCF_ALG_FALCON, "falcon");
  header_in_verify(QCF_ALG_DILITHIUM, "dilithium");
  header_in_verify(QCF_ALG_FALCON, "falcon");
  { qcf_key *z = NULL; uint8_t b[32] = {0};
    CHECK(qcf_key_import(QCF_ALG_DILITHIUM, b, sizeof b, b, sizeof b, NULL) == QCF_ERR_ARG, "import without out pointer refused");
    CHECK(qcf_key_import(QCF_ALG_DILITHIUM, NULL, 0, b, sizeof b, &z) == QCF_ERR_ARG && !z, "import with null private key refused");
    CHECK(qcf_key_import(QCF_ALG_DILITHIUM, b, sizeof b, b, sizeof b, &z) == QCF_ERR_MALFORMED && !z, "import of zero bytes rejected"); }
  printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
  return fails != 0;
}
