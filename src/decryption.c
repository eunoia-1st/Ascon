
#include "decryption.h"

#include "ascon.h"
#include "constants.h"
#include "initialization.h"
#include "associated_data.h"
#include "finalization.h"

#include <stdlib.h>
#include <string.h>

/*
 * Clear temporary plaintext from memory.
 */
static void secure_clear(uint8_t *buffer, size_t length)
{
    volatile uint8_t *p = buffer;

    while (length > 0) {
        *p++ = 0;
        length--;
    }
}

/*
 * Compare two tags without early exit.
 */
static int constant_time_compare(
    const uint8_t *a,
    const uint8_t *b,
    size_t length
)
{
    uint8_t difference = 0;

    for (size_t i = 0; i < length; i++) {
        difference |= a[i] ^ b[i];
    }

    return difference == 0;
}

int ascon_decrypt(
    const uint8_t key[16],
    const uint8_t nonce[16],
    const uint8_t *ad,
    size_t ad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    const uint8_t tag[16],
    uint8_t *plaintext
)
{
    /*
     * Validate input pointers.
     */
    if (key == NULL || nonce == NULL || tag == NULL) {
        return 0;
    }

    if (ad_length > 0 && ad == NULL) {
        return 0;
    }

    if (ciphertext_length > 0 &&
        (ciphertext == NULL || plaintext == NULL)) {
        return 0;
    }

    /*
     * Allocate temporary plaintext.
     * It will only be copied to the output after
     * successful tag verification.
     */
    uint8_t *temporary_plaintext = malloc(
        ciphertext_length > 0 ? ciphertext_length : 1
    );

    if (temporary_plaintext == NULL) {
        return 0;
    }

    AsconState state;

    /*
     * Step 1: Initialization.
     */
    ascon_initialize(&state, key, nonce);

    /*
     * Step 2: Associated Data Processing.
     */
    ascon_process_associated_data(
        &state,
        ad,
        ad_length
    );

    /*
     * Step 3: Ciphertext Processing.
     */
    size_t offset = 0;

    /*
     * Process complete 128-bit ciphertext blocks.
     */
    while (ciphertext_length - offset >= ASCON_RATE) {

        uint8_t rate_block[ASCON_RATE];

        ascon_store64_le(
            &rate_block[0],
            state.x[0]
        );

        ascon_store64_le(
            &rate_block[8],
            state.x[1]
        );

        /*
         * Recover plaintext:
         * P = State rate XOR Ciphertext.
         */
        for (size_t i = 0; i < ASCON_RATE; i++) {
            temporary_plaintext[offset + i] =
                rate_block[i] ^ ciphertext[offset + i];
        }

        /*
         * Update the rate portion of State
         * with the ciphertext block.
         */
        state.x[0] = ascon_load64_le(
            &ciphertext[offset]
        );

        state.x[1] = ascon_load64_le(
            &ciphertext[offset + 8]
        );

        /*
         * Apply Ascon-p[8].
         */
        ascon_permute(&state, ASCON_PB_ROUNDS);

        offset += ASCON_RATE;
    }

    /*
     * Process the final ciphertext block.
     * The remaining length can be zero.
     */
    size_t remaining = ciphertext_length - offset;

    uint8_t rate_block[ASCON_RATE];

    ascon_store64_le(&rate_block[0], state.x[0]);
    ascon_store64_le(&rate_block[8], state.x[1]);

    /*
     * Recover the remaining plaintext bytes.
     */
    for (size_t i = 0; i < remaining; i++) {
        temporary_plaintext[offset + i] =
            rate_block[i] ^ ciphertext[offset + i];
    }

    /*
     * Replace the processed rate bytes with ciphertext.
     */
    for (size_t i = 0; i < remaining; i++) {
        rate_block[i] = ciphertext[offset + i];
    }

    /*
     * Apply final-block padding to the State.
     */
    rate_block[remaining] ^= 0x01;

    state.x[0] = ascon_load64_le(&rate_block[0]);
    state.x[1] = ascon_load64_le(&rate_block[8]);

    /*
     * Step 4: Finalization and Tag Generation.
     */
    uint8_t calculated_tag[ASCON_TAG_SIZE];

    ascon_finalize(
        &state,
        key,
        calculated_tag
    );

    /*
     * Verify the calculated tag.
     */
    int valid = constant_time_compare(
        calculated_tag,
        tag,
        ASCON_TAG_SIZE
    );

    /*
     * Release plaintext only if the tag is valid.
     */
    if (valid) {
        if (ciphertext_length > 0) {
            memcpy(
                plaintext,
                temporary_plaintext,
                ciphertext_length
            );
        }
    }

    /*
     * Clear temporary sensitive data.
     */
    secure_clear(
        temporary_plaintext,
        ciphertext_length > 0 ? ciphertext_length : 1
    );

    free(temporary_plaintext);

    secure_clear(calculated_tag, sizeof(calculated_tag));

    return valid;
}
