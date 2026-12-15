#ifndef PLAINTEXT_H
#define PLAINTEXT_H

#include <stdint.h>
#include <stddef.h>
#include "ascon.h"

void ascon_encrypt_plaintext(
    AsconState *state,
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t plaintext_length
);

#endif
