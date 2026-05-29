/*
 * T1-09 — constant-time comparison.
 *
 * Constant-time concerns live in the primitives, not in the wrapper —
 * a PKCS#11 wrapper that compares MACs / digests / certificate hashes
 * MUST do so via OpenSSL's CRYPTO_memcmp (or libp11/PKCS#11 helpers),
 * never plain memcmp. This driver dudect-stresses CRYPTO_memcmp —
 * the same function cw_sign would (and any future cw_mac_compare
 * would) use, and the one this stack's wrappers should pick.
 *
 * If this ever flips to LEAKAGE_DETECTED the wrapper-of-wrapper has a
 * security bug regardless of what libp11 does — so it's the right T1-09
 * check for *this* layer.
 */
#define DUDECT_IMPLEMENTATION
#include <dudect.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

#define MAC_LEN 32   /* SHA-256 / HMAC-SHA256 output size */

static const uint8_t reference[MAC_LEN] = {0};

uint8_t do_one_computation(uint8_t *data) {
    /* CRYPTO_memcmp returns 0 iff equal — same as plain memcmp.
     * Constant time across all input bytes is the contract. */
    int diff = CRYPTO_memcmp(data, reference, MAC_LEN);
    return (uint8_t)diff;
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes) {
    randombytes(input_data, c->number_measurements * c->chunk_size);
    for (size_t i = 0; i < c->number_measurements; i++) {
        classes[i] = randombit();
        if (classes[i] == 0) {
            /* Class 0 = input equals the reference (worst-case for a
             * leaky memcmp — early-exit on full match). */
            memset(input_data + i * c->chunk_size, 0x00, c->chunk_size);
        }
    }
}

int main(void) {
    dudect_config_t config = {
        .chunk_size = MAC_LEN,
        .number_measurements = 10000,
    };
    dudect_ctx_t ctx;
    dudect_init(&ctx, &config);

    const int MAX_ITERS = 20;
    int iters = 0;
    dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
    while (state == DUDECT_NO_LEAKAGE_EVIDENCE_YET && iters < MAX_ITERS) {
        state = dudect_main(&ctx);
        iters++;
    }
    dudect_free(&ctx);
    printf("dudect iterations=%d state=%d\n", iters, (int)state);
    return state == DUDECT_LEAKAGE_FOUND ? 1 : 0;
}
