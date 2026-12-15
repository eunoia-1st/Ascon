
#ifndef DECRYPTION_H
#define DECRYPTION_H

#include <stdint.h>
#include <stddef.h>

int ascon_decrypt(
    const uint8_t key[16],
    const uint8_t nonce[16],
    const uint8_t *ad,
    size_t ad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    const uint8_t tag[16],
    uint8_t *plaintext
);

#endif
