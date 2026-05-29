/*
 * crypto_wrapper.h — a tiny "wrapper-of-wrapper" sitting on top of libp11.
 *
 *   user code   ─┐
 *                ├─► crypto_wrapper.c (THIS LAYER, tool1 target)
 *                │       │
 *                │       └─► libp11 PKCS11_* API (tool2 target)
 *                │                 │
 *                │                 └─► softHSM2 (or any PKCS#11 module)
 *                │                            │
 *                │                            └─► OpenSSL EVP for signature/verify
 *                ↓
 *           EVP_sign / EVP_verify on a PRIV_KEY backed by the token
 *
 * The public surface is intentionally small — just enough that the dynamic
 * drivers in tests/ can drive a real token-backed sign/verify round trip
 * without each driver having to redo the PKCS#11 dance.
 *
 * Thread safety: cw_ctx_open / cw_ctx_close manage one PKCS11_CTX. The
 * cw_sign / cw_verify pair is reentrant on a shared opened context — that
 * is exactly the property T1-07 (TSAN) probes.
 */
#ifndef CRYPTO_WRAPPER_H
#define CRYPTO_WRAPPER_H

#include <stddef.h>
#include <openssl/evp.h>

typedef struct cw_ctx cw_ctx_t;

cw_ctx_t *cw_ctx_open(const char *module_path, const char *pin);
void      cw_ctx_close(cw_ctx_t *ctx);

/* Sign `msg_len` bytes of `msg` with the first available private key on the
 * logged-in token. Writes signature into `sig` (up to `*sig_len`); on
 * success updates *sig_len to actual length and returns 0.
 *
 * Returns negative on PKCS#11 / EVP failure. Out-buffer is zeroed before
 * any error return so callers never observe partial garbage. */
int cw_sign(cw_ctx_t *ctx,
            const unsigned char *msg, size_t msg_len,
            unsigned char *sig, size_t *sig_len);

/* Companion verify using the matching public key. Returns 0 on valid
 * signature, 1 on verification failure (still "not an error"), <0 on
 * structural / EVP error. */
int cw_verify(cw_ctx_t *ctx,
              const unsigned char *msg, size_t msg_len,
              const unsigned char *sig, size_t sig_len);

#endif
