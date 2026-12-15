#ifndef INITIALIZATION_H
#define INITIALIZATION_H

#include <stdint.h>
#include "ascon.h"

/*
 * Melakukan initialization Ascon-AEAD128.
 *
 * Input:
 *   key   = 16 byte
 *   nonce = 16 byte
 *
 * Output:
 *   state = state setelah P12 dan key injection
 */
void ascon_initialize(
    AsconState *state,
    const uint8_t key[16],
    const uint8_t nonce[16]
);

#endif
