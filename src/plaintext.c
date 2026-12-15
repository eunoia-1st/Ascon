#include "plaintext.h"
#include "ascon.h"
#include "constants.h"

#include <string.h>

void ascon_encrypt_plaintext(AsconState *state, const uint8_t *plaintext,
                             uint8_t *ciphertext, size_t plaintext_length) {
    size_t offset = 0;

    /*
     * Process complete 128-bit plaintext blocks.
     */
    while (plaintext_length - offset >= ASCON_RATE) {

        /*
         * XOR plaintext into the first 128 bits of State.
         */
        state->x[0] ^= ascon_load64_le(&plaintext[offset]);
        state->x[1] ^= ascon_load64_le(&plaintext[offset + 8]);

        /*
         * Extract the ciphertext block.
         */
        ascon_store64_le(&ciphertext[offset], state->x[0]);
        ascon_store64_le(&ciphertext[offset + 8], state->x[1]);

        /*
         * Apply Ascon-p[8].
         */
        ascon_permute(state, ASCON_PB_ROUNDS);

        offset += ASCON_RATE;
    }

    /*
     * Process the final plaintext block with padding.
     * This block can also be empty.
     */
    size_t remaining = plaintext_length - offset;

    uint8_t last_block[ASCON_RATE] = {0};
    uint8_t output_block[ASCON_RATE];

    /*
     * Copy remaining plaintext bytes.
     */
    if (remaining > 0) {
        memcpy(last_block, &plaintext[offset], remaining);
    }

    /*
     * Append padding byte 0x01.
     */
    last_block[remaining] = 0x01;

    /*
     * XOR padded plaintext into the first 128 bits of State.
     */
    state->x[0] ^= ascon_load64_le(&last_block[0]);
    state->x[1] ^= ascon_load64_le(&last_block[8]);

    /*
     * Extract only the ciphertext bytes
     * corresponding to the original plaintext length.
     */
    ascon_store64_le(&output_block[0], state->x[0]);
    ascon_store64_le(&output_block[8], state->x[1]);

    for (size_t i = 0; i < remaining; i++) {
        ciphertext[offset + i] = output_block[i];
    }
}
