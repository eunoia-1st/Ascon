
#include "finalization.h"
#include "constants.h"
#include "ascon.h"

void ascon_finalize(
    AsconState *state,
    const uint8_t key[16],
    uint8_t tag[16]
)
{
    /*
     * Load the 128-bit key into two 64-bit words.
     */
    uint64_t k0 = ascon_load64_le(&key[0]);
    uint64_t k1 = ascon_load64_le(&key[8]);

    /*
     * Step 1: Key Addition.
     *
     * S = S XOR (0^128 || K || 0^64)
     */
    state->x[2] ^= k0;
    state->x[3] ^= k1;

    /*
     * Step 2: Apply Ascon-p[12].
     */
    ascon_permute(state, ASCON_PA_ROUNDS);

    /*
     * Step 3: Generate the 128-bit Authentication Tag.
     *
     * T = S[192:319] XOR K
     */
    uint64_t t0 = state->x[3] ^ k0;
    uint64_t t1 = state->x[4] ^ k1;

    /*
     * Store the tag in little-endian byte order.
     */
    ascon_store64_le(&tag[0], t0);
    ascon_store64_le(&tag[8], t1);
}
