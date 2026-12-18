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
#include "kat.h"

#define KAT_FILE "tests/vectors/LWC_AEAD_KAT_128_128.txt"
#define TAG_SIZE 16

/* Menghapus whitespace di awal dan akhir string. */
static char *trim(char *text)
{
    while (isspace((unsigned char)*text)) {
        text++;
    }

    char *end = text + strlen(text);

    while (end > text && isspace((unsigned char)end[-1])) {
        end--;
    }

    *end = '\0';
    return text;
}

/* Membuat salinan string secara dinamis. */
static char *copy_string(const char *text)
{
    size_t length = strlen(text);
    char *copy = malloc(length + 1);

    if (copy != NULL) {
        memcpy(copy, text, length + 1);
    }

    return copy;
}

/* Mengubah satu karakter hexadecimal menjadi nilai 0-15. */
static int hex_value(char character)
{
    if (character >= '0' && character <= '9') {
        return character - '0';
    }

    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }

    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }

    return -1;
}

/* Mengubah string hexadecimal menjadi array byte. */
static uint8_t *hex_to_bytes(const char *hex, size_t *length)
{
    size_t hex_length = strlen(hex);

    if (hex_length % 2 != 0) {
        return NULL;
    }

    *length = hex_length / 2;

    uint8_t *bytes = malloc(*length > 0 ? *length : 1);

    if (bytes == NULL) {
        return NULL;
    }

    for (size_t i = 0; i < *length; i++) {
        int high = hex_value(hex[i * 2]);
        int low = hex_value(hex[i * 2 + 1]);

        if (high < 0 || low < 0) {
            free(bytes);
            return NULL;
        }

        bytes[i] = (uint8_t)((high << 4) | low);
    }

    return bytes;
}

/* Menguji satu test vector. Mengembalikan 1 jika PASS. */
static int test_vector(
    const char *count,
    const char *key_hex,
    const char *nonce_hex,
    const char *pt_hex,
    const char *ad_hex,
    const char *ct_hex
)
{
    size_t key_length, nonce_length;
    size_t pt_length, ad_length, ct_length;

    uint8_t *key = hex_to_bytes(key_hex, &key_length);
    uint8_t *nonce = hex_to_bytes(nonce_hex, &nonce_length);
    uint8_t *plaintext = hex_to_bytes(pt_hex, &pt_length);
    uint8_t *ad = hex_to_bytes(ad_hex, &ad_length);
    uint8_t *expected = hex_to_bytes(ct_hex, &ct_length);

    if (!key || !nonce || !plaintext || !ad || !expected) {
        printf("Count %s: ERROR - Invalid hexadecimal data\n", count);
        goto error;
    }

    if (key_length != 16 || nonce_length != 16 ||
        ct_length != pt_length + TAG_SIZE) {
        printf("Count %s: ERROR - Invalid vector length\n", count);
        goto error;
    }

    uint8_t *ciphertext = calloc(pt_length > 0 ? pt_length : 1, 1);
    uint8_t tag[TAG_SIZE];

    if (ciphertext == NULL) {
        printf("Count %s: ERROR - Memory allocation failed\n", count);
        goto error;
    }

    AsconState state;

    ascon_initialize(&state, key, nonce);

    ascon_process_associated_data(&state, ad, ad_length);

    ascon_encrypt_plaintext(
        &state,
        plaintext,
        ciphertext,
        pt_length
    );

    ascon_finalize(&state, key, tag);

    int passed = 1;

    /* Bandingkan bagian ciphertext. */
    if (pt_length > 0 &&
        memcmp(ciphertext, expected, pt_length) != 0) {
        passed = 0;
    }

    /* Bandingkan authentication tag. */
    if (memcmp(tag, expected + pt_length, TAG_SIZE) != 0) {
        passed = 0;
    }

    if (passed) {
        printf("Count %-6s : PASS\n", count);
    } else {
        printf("Count %-6s : FAIL\n", count);

        printf("  PT length : %zu bytes (mod 16 = %zu)\n",
            pt_length, pt_length % 16);

        printf("  AD length : %zu bytes (mod 16 = %zu)\n",
            ad_length, ad_length % 16);

        if (pt_length > 0 &&
            memcmp(ciphertext, expected, pt_length) != 0) {
            printf("  Mismatch  : Ciphertext\n");
        }

        if (memcmp(tag, expected + pt_length, TAG_SIZE) != 0) {
            printf("  Mismatch  : Authentication Tag\n");
        }
    }

    free(ciphertext);
    free(key);
    free(nonce);
    free(plaintext);
    free(ad);
    free(expected);

    return passed;

error:
    free(key);
    free(nonce);
    free(plaintext);
    free(ad);
    free(expected);

    return 0;
}

void ascon_run_kat(void)
{
    FILE *file = fopen(KAT_FILE, "r");

    if (file == NULL) {
        printf("\nERROR: Cannot open KAT file:\n%s\n", KAT_FILE);
        printf("Pastikan program dijalankan dari direktori utama project.\n");
        return;
    }

    char line[1024 * 1024];

    char *count = NULL;
    char *key = NULL;
    char *nonce = NULL;
    char *pt = NULL;
    char *ad = NULL;
    char *ct = NULL;

    unsigned int total = 0;
    unsigned int passed = 0;
    unsigned int failed = 0;

    printf("\n====================================\n");
    printf("       ASCON-AEAD128 FULL KAT\n");
    printf("====================================\n");

    while (fgets(line, sizeof(line), file) != NULL) {
        char *equals = strchr(line, '=');

        if (equals == NULL) {
            continue;
        }

        *equals = '\0';

        char *field = trim(line);
        char *value = trim(equals + 1);

        if (strcmp(field, "Count") == 0) {
            free(count);
            count = copy_string(value);
        } else if (strcmp(field, "Key") == 0) {
            free(key);
            key = copy_string(value);
        } else if (strcmp(field, "Nonce") == 0) {
            free(nonce);
            nonce = copy_string(value);
        } else if (strcmp(field, "PT") == 0) {
            free(pt);
            pt = copy_string(value);
        } else if (strcmp(field, "AD") == 0) {
            free(ad);
            ad = copy_string(value);
        } else if (strcmp(field, "CT") == 0) {
            free(ct);
            ct = copy_string(value);

            if (count && key && nonce && pt && ad && ct) {
                total++;

                if (test_vector(count, key, nonce, pt, ad, ct)) {
                    passed++;
                } else {
                    failed++;
                }
            }

            free(count);
            free(key);
            free(nonce);
            free(pt);
            free(ad);
            free(ct);

            count = NULL;
            key = NULL;
            nonce = NULL;
            pt = NULL;
            ad = NULL;
            ct = NULL;
        }
    }

    fclose(file);

    free(count);
    free(key);
    free(nonce);
    free(pt);
    free(ad);
    free(ct);

    printf("\n====================================\n");
    printf("           KAT SUMMARY\n");
    printf("====================================\n");
    printf("Total Test Vector : %u\n", total);
    printf("Passed            : %u\n", passed);
    printf("Failed            : %u\n", failed);
    printf("------------------------------------\n");

    if (total > 0 && failed == 0) {
        printf("Overall Result    : PASS\n");
    } else {
        printf("Overall Result    : FAIL\n");
    }

    printf("====================================\n");
}
