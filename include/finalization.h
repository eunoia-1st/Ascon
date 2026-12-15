
#ifndef FINALIZATION_H
#define FINALIZATION_H

#include <stdint.h>
#include "ascon.h"

void ascon_finalize(
    AsconState *state,
    const uint8_t key[16],
    uint8_t tag[16]
);

#endif
