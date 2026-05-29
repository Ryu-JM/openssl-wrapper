/*
 * T1-11 — leak check. Exercises the full open → sign → verify → close
 * loop on a real token; Valgrind reports any handle/EVP_PKEY/PKCS11_KEY
 * we forget to free in either the wrapper-of-wrapper or libp11.
 *
 * Loop count is small (5) — Valgrind serialises the run heavily, but
 * even one full lifecycle is enough to catch the obvious leaks
 * (PKCS11_CTX, PKCS11_SLOT array, EVP_PKEY pairs).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../wrapper/crypto_wrapper.h"

static const char *getenv_or(const char *name, const char *dflt) {
    const char *v = getenv(name);
    return (v && *v) ? v : dflt;
}

int main(void) {
    const char *module = getenv_or("PKCS11_MODULE",
                                   "/usr/lib/softhsm/libsofthsm2.so");
    const char *pin    = getenv_or("PKCS11_PIN", "1234");

    int total_errs = 0;
    for (int round = 0; round < 5; round++) {
        cw_ctx_t *ctx = cw_ctx_open(module, pin);
        if (!ctx) {
            fprintf(stderr, "round %d: cw_ctx_open failed\n", round);
            return 2;   /* env-not-ready */
        }

        unsigned char msg[64];
        memset(msg, (unsigned char)round, sizeof(msg));
        unsigned char sig[1024];
        size_t sig_len = sizeof(sig);

        int rc = cw_sign(ctx, msg, sizeof(msg), sig, &sig_len);
        if (rc != 0) {
            fprintf(stderr, "round %d: cw_sign rc=%d\n", round, rc);
            total_errs++;
        } else if (cw_verify(ctx, msg, sizeof(msg), sig, sig_len) != 0) {
            fprintf(stderr, "round %d: verify mismatch\n", round);
            total_errs++;
        }

        cw_ctx_close(ctx);
    }

    printf("rounds=5 errors=%d\n", total_errs);
    return total_errs == 0 ? 0 : 1;
}
