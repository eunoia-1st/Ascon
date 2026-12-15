#include "ascon.h"
#include "constants.h"

/*
 * Rotate Right 64-bit
 */
uint64_t ascon_rotr64(uint64_t value, unsigned int shift) {
    shift &= 63;

    if (shift == 0) {
        return value;
    }

    return (value >> shift) | (value << (64 - shift));
}

/*
 * Membaca 8 byte menjadi word 64-bit
 * dengan little-endian.
 */
uint64_t ascon_load64_le(const uint8_t *bytes) {
    uint64_t value = 0;

    for (unsigned int i = 0; i < 8; i++) {
        value |= ((uint64_t)bytes[i]) << (8 * i);
    }

    return value;
}

/*
 * Menyimpan word 64-bit menjadi 8 byte
 * dengan little-endian.
 */
void ascon_store64_le(uint8_t *bytes, uint64_t value) {
    for (unsigned int i = 0; i < 8; i++) {
        bytes[i] = (uint8_t)(value >> (8 * i));
    }
}

/*
 * Satu ronde permutation Ascon.
 */
void ascon_round(AsconState *state, uint8_t constant) {
    uint64_t x0 = state->x[0];
    uint64_t x1 = state->x[1];
    uint64_t x2 = state->x[2];
    uint64_t x3 = state->x[3];
    uint64_t x4 = state->x[4];

    uint64_t t0, t1, t2, t3, t4;

    /* ==================================
       1. ADD ROUND CONSTANT
       ================================== */

    x2 ^= constant;

    /* ==================================
       2. SUBSTITUTION LAYER (S-BOX)
       ================================== */

    x0 ^= x4;
    x4 ^= x3;
    x2 ^= x1;

    t0 = x0 ^ (~x1 & x2);
    t1 = x1 ^ (~x2 & x3);
    t2 = x2 ^ (~x3 & x4);
    t3 = x3 ^ (~x4 & x0);
    t4 = x4 ^ (~x0 & x1);

    t1 ^= t0;
    t0 ^= t4;
    t3 ^= t2;
    t2 = ~t2;

    /* ==================================
       3. LINEAR DIFFUSION LAYER
       ================================== */

    x0 = t0 ^ ascon_rotr64(t0, 19) ^ ascon_rotr64(t0, 28);

    x1 = t1 ^ ascon_rotr64(t1, 61) ^ ascon_rotr64(t1, 39);

    x2 = t2 ^ ascon_rotr64(t2, 1) ^ ascon_rotr64(t2, 6);

    x3 = t3 ^ ascon_rotr64(t3, 10) ^ ascon_rotr64(t3, 17);

    x4 = t4 ^ ascon_rotr64(t4, 7) ^ ascon_rotr64(t4, 41);

    /* Simpan hasil ke state */

    state->x[0] = x0;
    state->x[1] = x1;
    state->x[2] = x2;
    state->x[3] = x3;
    state->x[4] = x4;
}

/*
 * Permutation P12 atau P8.
 */
void ascon_permute(AsconState *state, unsigned int rounds) {
    if (rounds != 12 && rounds != 8) {
        return;
    }

    unsigned int start = 12 - rounds;

    for (unsigned int i = start; i < 12; i++) {
        ascon_round(state, ASCON_ROUND_CONSTANTS[i]);
    }
}
