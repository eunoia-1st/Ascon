#ifndef ASCON_H
#define ASCON_H

#include <stdint.h>
#include <stddef.h>

/*
 * Ascon menggunakan state berukuran 320 bit,
 * yang terdiri dari lima word 64-bit.
 */
typedef struct {
    uint64_t x[5];
} AsconState;

/* Operasi dasar */
uint64_t ascon_rotr64(uint64_t value, unsigned int shift);

uint64_t ascon_load64_le(const uint8_t *bytes);

void ascon_store64_le(uint8_t *bytes, uint64_t value);

/* Permutation */
void ascon_round(AsconState *state, uint8_t constant);

void ascon_permute(AsconState *state, unsigned int rounds);

#endif
