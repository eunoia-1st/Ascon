
#include "associated_data.h"
#include "ascon.h"
#include "constants.h"

void ascon_process_associated_data(AsconState *state, const uint8_t *ad,
                                   size_t ad_length) {
    size_t offset = 0;

    /*
     * Process complete 128-bit AD blocks.
     */
    while (ad_length - offset >= ASCON_RATE) {

        state->x[0] ^= ascon_load64_le(&ad[offset]);
        state->x[1] ^= ascon_load64_le(&ad[offset + 8]);

        ascon_permute(state, ASCON_PB_ROUNDS);

        offset += ASCON_RATE;
    }

    /*
     * Process the final AD block with padding.
     * This block can also be empty.
     */
    if (ad_length > 0) {

        uint8_t last_block[ASCON_RATE] = {0};

        size_t remaining = ad_length - offset;

        for (size_t i = 0; i < remaining; i++) {
            last_block[i] = ad[offset + i];
        }

        last_block[remaining] = 0x01;

        state->x[0] ^= ascon_load64_le(&last_block[0]);
        state->x[1] ^= ascon_load64_le(&last_block[8]);

        ascon_permute(state, ASCON_PB_ROUNDS);
    }

    /*
     * Domain Separation.
     */
    state->x[4] ^= UINT64_C(0x8000000000000000);
}
