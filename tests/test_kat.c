
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "ascon.h"
#include "initialization.h"
#include "associated_data.h"
#include "plaintext.h"
#include "finalization.h"

#define KAT_FILE "tests/LWC_AEAD_KAT_128_128.txt"
#define MAX_BYTES 16384
#define MAX_HEX   (MAX_BYTES * 2)

static int read_field(
    FILE *file,
    const char *expected_name,
    char *value,
    size_t capacity
)
{
    char line[MAX_HEX + 128];

    if (fgets(line, sizeof(line), file) == NULL) {
        return 0;
    }

    char *separator = strchr(line, '=');

    if (separator == NULL) {
        return 0;
    }

    *separator = '\0';

    // Hapus spasi di akhir nama field.
    char *name_end = line + strlen(line);

    while (name_end > line &&
           isspace((unsigned char)name_end[-1])) {
        *--name_end = '\0';
    }

    if (strcmp(line, expected_name) != 0) {
        return 0;
    }

    char *start = separator + 1;

    while (isspace((unsigned char)*start)) {
        start++;
    }

    size_t length = strlen(start);

    while (length > 0 &&
           isspace((unsigned char)start[length - 1])) {
        length--;
    }

    if (length >= capacity) {
        return 0;
    }

    memcpy(value, start, length);
    value[length] = '\0';

    return 1;
}

static int hex_decode(
    const char *hex,
    uint8_t *output,
    size_t capacity,
    size_t *output_length
)
{
    size_t length = strlen(hex);

    if (length % 2 != 0 || length / 2 > capacity) {
        return 0;
    }

    for (size_t i = 0; i < length; i += 2) {
        unsigned int byte;

        if (!isxdigit((unsigned char)hex[i]) ||
            !isxdigit((unsigned char)hex[i + 1])) {
            return 0;
        }

        if (sscanf(hex + i, "%2x", &byte) != 1) {
            return 0;
        }

        output[i / 2] = (uint8_t)byte;
    }

    *output_length = length / 2;

    return 1;
}

int main(void)
{
    FILE *file = fopen(KAT_FILE, "r");

    if (file == NULL) {
        perror("Cannot open KAT file");
        return 1;
    }

    char line[MAX_HEX + 128];

    char key_hex[33];
    char nonce_hex[33];
    char pt_hex[MAX_HEX + 1];
    char ad_hex[MAX_HEX + 1];
    char ct_hex[MAX_HEX + 1];

    uint8_t key[16];
    uint8_t nonce[16];

    uint8_t plaintext[MAX_BYTES];
    uint8_t ad[MAX_BYTES];

    uint8_t expected[MAX_BYTES];
    uint8_t ciphertext[MAX_BYTES];
    uint8_t tag[16];

    uint8_t actual[MAX_BYTES];

    size_t key_len, nonce_len;
    size_t pt_len, ad_len, expected_len;

    unsigned int count;
    unsigned int total = 0;
    unsigned int passed = 0;
    unsigned int failed = 0;

    printf("====================================\n");
    printf("       ASCON-AEAD128 KAT TEST\n");
    printf("====================================\n\n");

    while (fgets(line, sizeof(line), file) != NULL) {

        if (sscanf(line, "Count = %u", &count) != 1) {
            continue;
        }

        int valid =
            read_field(file, "Key", key_hex, sizeof(key_hex)) &&
            read_field(file, "Nonce", nonce_hex, sizeof(nonce_hex)) &&
            read_field(file, "PT", pt_hex, sizeof(pt_hex)) &&
            read_field(file, "AD", ad_hex, sizeof(ad_hex)) &&
            read_field(file, "CT", ct_hex, sizeof(ct_hex));

        if (!valid) {
            printf("Test Case %u: INVALID FORMAT\n", count);
            failed++;
            total++;
            break;
        }

        valid =
            hex_decode(key_hex, key, sizeof(key), &key_len) &&
            hex_decode(nonce_hex, nonce, sizeof(nonce), &nonce_len) &&
            hex_decode(pt_hex, plaintext, sizeof(plaintext), &pt_len) &&
            hex_decode(ad_hex, ad, sizeof(ad), &ad_len) &&
            hex_decode(ct_hex, expected, sizeof(expected), &expected_len);

        if (!valid || key_len != 16 || nonce_len != 16 ||
            pt_len > sizeof(ciphertext) ||
            expected_len != pt_len + 16) {

            printf("Test Case %u: INVALID DATA\n", count);
            failed++;
            total++;
            continue;
        }

        AsconState state;

        // 1. Initialization
        ascon_initialize(&state, key, nonce);

        // 2. Associated Data Processing
        ascon_process_associated_data(&state, ad, ad_len);

        // 3. Plaintext Encryption
        ascon_encrypt_plaintext(
            &state,
            plaintext,
            ciphertext,
            pt_len
        );

        // 4. Finalization
        ascon_finalize(&state, key, tag);

        // 5. Gabungkan ciphertext dan tag
        memcpy(actual, ciphertext, pt_len);
        memcpy(actual + pt_len, tag, 16);

        // 6. Bandingkan dengan hasil KAT
        total++;

        if (memcmp(actual, expected, expected_len) == 0) {
            passed++;
            printf("Test Case %u: PASS\n", count);
        } else {
            failed++;
            printf("Test Case %u: FAIL\n", count);
        }
    }

    fclose(file);

    printf("\n====================================\n");
    printf("             TEST RESULT\n");
    printf("====================================\n");
    printf("Total Test Cases : %u\n", total);
    printf("Passed           : %u\n", passed);
    printf("Failed           : %u\n", failed);

    if (total > 0 && failed == 0) {
        printf("\nOverall Result   : PASS\n");
    } else {
        printf("\nOverall Result   : FAIL\n");
    }

    return (total > 0 && failed == 0) ? 0 : 1;
}
