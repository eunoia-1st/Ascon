#include "initialization.h"
#include "ascon.h"
#include "constants.h"

void ascon_initialize(AsconState *state, const uint8_t key[16],
                      const uint8_t nonce[16]) {
    /*
     * 1. Load Key menjadi dua word 64-bit.
     */
    uint64_t k0 = ascon_load64_le(&key[0]);
    uint64_t k1 = ascon_load64_le(&key[8]);

    /*
     * 2. Load Nonce menjadi dua word 64-bit.
     */
    uint64_t n0 = ascon_load64_le(&nonce[0]);
    uint64_t n1 = ascon_load64_le(&nonce[8]);

    /*
     * 3. Membentuk initial state:
     *
     * S0 = IV
     * S1 = K0
     * S2 = K1
     * S3 = N0
     * S4 = N1
     */
    state->x[0] = ASCON_AEAD128_IV;
    state->x[1] = k0;
    state->x[2] = k1;
    state->x[3] = n0;
    state->x[4] = n1;

    /*
     * 4. Permutation P12.
     */
    ascon_permute(state, ASCON_PA_ROUNDS);

    /*
     * 5. Key Injection.
     *
     * S3 = S3 XOR K0
     * S4 = S4 XOR K1
     */
    state->x[3] ^= k0;
    state->x[4] ^= k1;
}
