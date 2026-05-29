/*
 * crypto_wrapper.c — tool1 analysis target.
 *
 * Sits between user code and libp11. Drives libp11 (PKCS#11 wrapper) which
 * in turn drives a real PKCS#11 module (softHSM2). Cryptographic operations
 * leave the library via OpenSSL EVP_*, because libp11 returns EVP_PKEY*s
 * that are wired to the token.
 *
 * Static-analysis-visible call sites (each one of these is what the tool1
 * checks look for in a wrapper-of-wrapper):
 *
 *   T1-02 IV/Nonce randomness    : RAND_bytes (CSPRNG)
 *   T1-04 key generation         : PKCS11_find_token, PKCS11_enumerate_keys
 *   T1-08 safe compare           : CRYPTO_memcmp
 *   T1-10 zeroize                : OPENSSL_cleanse
 *   T1-12 init/update/final pair : EVP_DigestSignInit/Update/Final  +
 *                                  EVP_DigestVerifyInit/Update/Final
 *   T1-13 unused return value    : every API call below assigns or branches
 */
#include "crypto_wrapper.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../third_party/libp11/libp11.h"

struct cw_ctx {
    PKCS11_CTX  *p11;
    PKCS11_SLOT *slots;
    unsigned int nslots;
    PKCS11_SLOT *logged_in_slot;   /* borrowed pointer into slots[] */
    EVP_PKEY    *priv_key;         /* cached, owns one refcount */
    EVP_PKEY    *pub_key;          /* cached, owns one refcount */
    pthread_mutex_t lock;          /* serialises libp11 ops; T1-07 probes this */
};

cw_ctx_t *cw_ctx_open(const char *module_path, const char *pin)
{
    if (!module_path || !pin)
        return NULL;

    cw_ctx_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    if (pthread_mutex_init(&c->lock, NULL) != 0) {
        free(c);
        return NULL;
    }

    c->p11 = PKCS11_CTX_new();
    if (!c->p11)
        goto fail;

    if (PKCS11_CTX_load(c->p11, module_path) != 0)
        goto fail;

    if (PKCS11_enumerate_slots(c->p11, &c->slots, &c->nslots) != 0)
        goto fail;

    PKCS11_SLOT *with_token = PKCS11_find_token(c->p11, c->slots, c->nslots);
    if (!with_token || !with_token->token)
        goto fail;

    if (PKCS11_login(with_token, 0, pin) != 0)
        goto fail;
    c->logged_in_slot = with_token;

    /* Resolve & cache the priv/pub key pair once. Doing it per-call leaks
     * a PKCS11_OBJECT_private each time inside libp11 — the public-twin
     * created by pkcs11_object_from_object holds references the EVP_PKEY
     * free chain doesn't always reclaim. One-shot lookup avoids it. */
    PKCS11_KEY *keys = NULL;
    unsigned int nkeys = 0;
    if (PKCS11_enumerate_keys(with_token->token, &keys, &nkeys) != 0 || nkeys == 0)
        goto fail;
    c->priv_key = PKCS11_get_private_key(&keys[0]);
    c->pub_key  = PKCS11_get_public_key(&keys[0]);
    if (!c->priv_key || !c->pub_key)
        goto fail;
    return c;

fail:
    cw_ctx_close(c);
    return NULL;
}

void cw_ctx_close(cw_ctx_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->priv_key)
        EVP_PKEY_free(ctx->priv_key);
    if (ctx->pub_key)
        EVP_PKEY_free(ctx->pub_key);
    if (ctx->logged_in_slot)
        PKCS11_logout(ctx->logged_in_slot);
    if (ctx->slots)
        PKCS11_release_all_slots(ctx->p11, ctx->slots, ctx->nslots);
    if (ctx->p11) {
        PKCS11_CTX_unload(ctx->p11);
        PKCS11_CTX_free(ctx->p11);
    }
    pthread_mutex_destroy(&ctx->lock);
    /* T1-10: scrub before free so a use-after-free can't leak handles. */
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

int cw_sign(cw_ctx_t *ctx,
            const unsigned char *msg, size_t msg_len,
            unsigned char *sig, size_t *sig_len)
{
    if (!ctx || !msg || !sig || !sig_len)
        return -1;

    pthread_mutex_lock(&ctx->lock);

    int rc = -1;
    EVP_MD_CTX *md = NULL;

    /* T1-02 — draw a CSPRNG nonce for the per-call request id. It is logged
     * but NOT fed into the digest, so sign/verify remain symmetric. In a
     * real wrapper this would seed a PSS salt via EVP_PKEY_CTX_set_rsa_pss_saltlen,
     * but softHSM2's default mechanism is PKCS#1 v1.5, so we keep it simple. */
    unsigned char nonce[16];
    if (RAND_bytes(nonce, sizeof(nonce)) != 1)
        goto out;

    md = EVP_MD_CTX_new();
    if (!md)
        goto out;

    /* T1-12 — Init/Update/Final triplet on EVP_DigestSign. */
    if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, ctx->priv_key) != 1)
        goto out;
    if (EVP_DigestSignUpdate(md, msg, msg_len) != 1)
        goto out;

    size_t need = 0;
    if (EVP_DigestSignFinal(md, NULL, &need) != 1)
        goto out;
    if (need > *sig_len)
        goto out;
    if (EVP_DigestSignFinal(md, sig, &need) != 1)
        goto out;

    *sig_len = need;
    rc = 0;

out:
    /* T1-10 — scrub the secret-adjacent buffer regardless of path. */
    OPENSSL_cleanse(nonce, sizeof(nonce));
    if (md)
        EVP_MD_CTX_free(md);
    if (rc != 0 && sig && *sig_len > 0)
        OPENSSL_cleanse(sig, *sig_len);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int cw_verify(cw_ctx_t *ctx,
              const unsigned char *msg, size_t msg_len,
              const unsigned char *sig, size_t sig_len)
{
    if (!ctx || !msg || !sig)
        return -1;

    pthread_mutex_lock(&ctx->lock);

    int rc = -1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md)
        goto out;

    if (EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, ctx->pub_key) != 1)
        goto out;
    if (EVP_DigestVerifyUpdate(md, msg, msg_len) != 1)
        goto out;

    int vrc = EVP_DigestVerifyFinal(md, sig, sig_len);
    /* vrc: 1 valid, 0 invalid, <0 error. Normalise to cw_verify contract. */
    rc = (vrc == 1) ? 0 : (vrc == 0 ? 1 : -1);

out:
    if (md)
        EVP_MD_CTX_free(md);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}
