/*
 * T1-07 — thread safety. Drives cw_sign() from N worker threads on a
 * single shared cw_ctx_t. Any data race inside crypto_wrapper.c or
 * libp11 will trip TSAN; structural failure of any single sign call
 * fails the binary as well.
 *
 * Token assumption: softHSM2 is initialised at PKCS11_MODULE with an
 * RSA private key, slot login PIN = PKCS11_PIN. Both default via env.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../wrapper/crypto_wrapper.h"

#define THREADS 8
#define ITERS   16

static cw_ctx_t *ctx;
static volatile int fail_count;

static const char *getenv_or(const char *name, const char *dflt) {
    const char *v = getenv(name);
    return (v && *v) ? v : dflt;
}

static void *worker(void *arg) {
    int id = (int)(long)arg;
    unsigned char msg[64];
    unsigned char sig[1024];
    memset(msg, (unsigned char)id, sizeof(msg));
    for (int i = 0; i < ITERS; i++) {
        size_t sig_len = sizeof(sig);
        int rc = cw_sign(ctx, msg, sizeof(msg), sig, &sig_len);
        if (rc != 0) {
            fprintf(stderr, "thread %d iter %d: sign rc=%d sig_len=%zu\n",
                    id, i, rc, sig_len);
            __atomic_fetch_add(&fail_count, 1, __ATOMIC_RELAXED);
            return NULL;
        }
        int vrc = cw_verify(ctx, msg, sizeof(msg), sig, sig_len);
        if (vrc != 0) {
            fprintf(stderr, "thread %d iter %d: verify rc=%d\n", id, i, vrc);
            __atomic_fetch_add(&fail_count, 1, __ATOMIC_RELAXED);
            return NULL;
        }
    }
    return NULL;
}

int main(void) {
    const char *module = getenv_or("PKCS11_MODULE",
                                   "/usr/lib/softhsm/libsofthsm2.so");
    const char *pin    = getenv_or("PKCS11_PIN", "1234");

    ctx = cw_ctx_open(module, pin);
    if (!ctx) {
        fprintf(stderr, "cw_ctx_open failed (module=%s)\n", module);
        return 2;   /* env-not-ready, distinct from data-race failure */
    }

    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; i++)
        pthread_create(&t[i], NULL, worker, (void *)i);
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);

    cw_ctx_close(ctx);

    int errs = __atomic_load_n(&fail_count, __ATOMIC_RELAXED);
    printf("threads=%d iters=%d errors=%d\n", THREADS, ITERS, errs);
    return errs == 0 ? 0 : 1;
}
