/* QLAYER narrow shim over the Cellframe DAP SDK signature API.
 * SPDX-License-Identifier: GPL-3.0-or-later  (links GPL-3.0-or-later DAP SDK)
 *
 * Contract (reviewed against the pinned DAP SDK commit):
 *  - Only allowlisted algorithms and, per algorithm, one parameter set.
 *  - Secret key bytes leave this module through exactly one function,
 *    qcf_key_export_private (ABI 2), which exists for the encrypted keystore and may be
 *    called only inside qlayer-crypto-worker. See its comment for the caller's duties.
 *  - All outputs are copied into caller-owned buffers; every DAP allocation is
 *    released here with DAP_DELETE / dap_enc_key_delete. Callers never free C memory.
 *  - Inputs from untrusted sources are bounds-checked before any DAP call.
 *  - Not thread-safe: the caller serializes all calls.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

/* ABI 3 (2026-12-06): qcf_verify refuses an expected public key whose encoding is not exactly
   the one parameter set of the algorithm (QCF_ERR_MALFORMED), before any DAP parser runs. */
#define QCF_ABI_VERSION 3

enum qcf_status {
  QCF_OK = 0,
  QCF_VALID = 0,
  QCF_INVALID = 1,          /* well-formed, does not verify */
  QCF_ERR_ARG = -1,
  QCF_ERR_UNSUPPORTED = -2,
  QCF_ERR_INTERNAL = -3,
  QCF_ERR_CAPACITY = -4,    /* output buffer too small; *out_len holds required size */
  QCF_ERR_MALFORMED = -5,   /* signature container fails bounds/size checks */
  QCF_ERR_KEY_MISMATCH = -6 /* embedded public key differs from expected key */
};

enum qcf_alg {
  QCF_ALG_DILITHIUM = 1,   /* DAP_ENC_KEY_TYPE_SIG_DILITHIUM (DAP MODE_1 parameters) */
  QCF_ALG_FALCON = 2,      /* DAP_ENC_KEY_TYPE_SIG_FALCON */
  QCF_ALG_SPHINCSPLUS = 3  /* DAP_ENC_KEY_TYPE_SIG_SPHINCSPLUS */
};

typedef struct qcf_key qcf_key; /* opaque */

uint32_t qcf_abi_version(void);
int qcf_init(void);
int qcf_keygen(int alg, qcf_key **out_key);
void qcf_key_free(qcf_key *key);
int qcf_public_key(const qcf_key *key, uint8_t *out, size_t cap, size_t *out_len);
/* Produces a serialized dap_sign_t container (header || pkey || signature). */
int qcf_sign(qcf_key *key, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t cap, size_t *out_len);
/* Verifies a dap_sign_t container over msg AND that its embedded key equals expected_pub.
   expected_pub must be in the exact serialized form qcf_public_key writes (ABI 3). */
int qcf_verify(int alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
               const uint8_t *expected_pub, size_t expected_pub_len);

/* ---- ABI 2: key persistence. Callable only inside qlayer-crypto-worker. ---- */

/* Copies the serialized private key into a caller-owned buffer (capacity query as in
 * qcf_public_key). The shim wipes its own temporary copy. The caller must hold the bytes
 * only in memory it wipes, encrypt them before they reach any file, and never put them in
 * an IPC frame, a log line or an error message. */
int qcf_key_export_private(const qcf_key *key, uint8_t *out, size_t cap, size_t *out_len);

/* Rebuilds a key from buffers produced by qcf_key_export_private and qcf_public_key.
 * Rejected with QCF_ERR_MALFORMED unless both buffers have the exact size and header fields
 * of the allowlisted parameter set and serialize back to the same bytes, and with
 * QCF_ERR_KEY_MISMATCH unless a signature made with the private key verifies under the
 * public key. Header fields are checked before any DAP parser sees the buffers (R0-F7). */
int qcf_key_import(int alg, const uint8_t *priv, size_t priv_len, const uint8_t *pub, size_t pub_len,
                   qcf_key **out_key);
