#ifndef ASSOCIATED_DATA_H
#define ASSOCIATED_DATA_H

#include <stdint.h>
#include <stddef.h>
#include "ascon.h"

void ascon_process_associated_data(
    AsconState *state,
    const uint8_t *ad,
    size_t ad_length
);

#endif
