
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ascon.h"
#include "associated_data.h"
#include "constants.h"
#include "decryption.h"
#include "finalization.h"
#include "initialization.h"
#include "plaintext.h"
#include "kat.h"

#define MAX_INPUT 4096

/* Membaca input dari terminal */
static int read_input(const char *prompt, char *buffer, size_t size) {
    printf("%s", prompt);
    fflush(stdout);

    if (fgets(buffer, size, stdin) == NULL) {
        return 0;
    }

    char *newline = strchr(buffer, '\n');

    if (newline != NULL) {
        *newline = '\0';
    } else {
        /*
         * Membersihkan sisa karakter pada baris input,
         * termasuk Enter yang belum terbaca.
         */
        int ch;

        while ((ch = getchar()) != '\n' && ch != EOF) {
            /* Buang karakter tersisa */
        }
    }

    return 1;
}

/* Mengubah data hexadecimal menjadi byte */
static int hex_decode(const char *hex, uint8_t *output,
                      size_t expected_length) {
    if (strlen(hex) != expected_length * 2) {
        return 0;
    }

    for (size_t i = 0; i < expected_length; i++) {
        unsigned int value;

        if (sscanf(hex + (i * 2), "%2x", &value) != 1) {
            return 0;
        }

        output[i] = (uint8_t)value;
    }

    return 1;
}

/* Menampilkan byte dalam format hexadecimal */
static void print_hex(const char *label, const uint8_t *data, size_t length) {
    printf("%s: ", label);

    for (size_t i = 0; i < length; i++) {
        printf("%02X", data[i]);
    }

    printf("\n");
}

/* ================= ENCRYPTION ================= */

static void encryption_menu(void) {
    char key_hex[33];
    char nonce_hex[33];
    char plaintext[MAX_INPUT + 1];
    char ad[MAX_INPUT + 1];

    uint8_t key[ASCON_KEY_SIZE];
    uint8_t nonce[ASCON_NONCE_SIZE];

    uint8_t ciphertext[MAX_INPUT];
    uint8_t tag[ASCON_TAG_SIZE];

    printf("\n========== ENCRYPTION ==========\n");

    printf("\n--- CONTOH DATA ---\n");
    printf("Key        : 000102030405060708090A0B0C0D0E0F\n");
    printf("Nonce      : 101112131415161718191A1B1C1D1E1F\n");
    printf("AD         : UAS Kriptografi\n");
    printf("Plaintext  : Belajar ASCON AEAD128\n");
    printf("-------------------\n\n");

    if (!read_input("Key (32 hex): ", key_hex, sizeof(key_hex)) ||
        !read_input("Nonce (32 hex): ", nonce_hex, sizeof(nonce_hex)) ||
        !read_input("Associated Data: ", ad, sizeof(ad)) ||
        !read_input("Plaintext: ", plaintext, sizeof(plaintext))) {
        printf("Input error.\n");
        return;
    }

    if (!hex_decode(key_hex, key, ASCON_KEY_SIZE) ||
        !hex_decode(nonce_hex, nonce, ASCON_NONCE_SIZE)) {
        printf("\nError: Key atau Nonce tidak valid.\n");
        return;
    }

    size_t plaintext_length = strlen(plaintext);
    size_t ad_length = strlen(ad);

    AsconState state;

    ascon_initialize(&state, key, nonce);

    ascon_process_associated_data(&state, (const uint8_t *)ad, ad_length);

    ascon_encrypt_plaintext(&state, (const uint8_t *)plaintext, ciphertext,
                            plaintext_length);

    ascon_finalize(&state, key, tag);

    printf("\n========== ENCRYPTION RESULT ==========\n");

    print_hex("Ciphertext", ciphertext, plaintext_length);
    print_hex("Authentication Tag", tag, ASCON_TAG_SIZE);

    printf("\nEncryption completed successfully.\n");
}

/* ================= DECRYPTION ================= */

static void decryption_menu(void) {
    char key_hex[33];
    char nonce_hex[33];
    char tag_hex[33];
    char ciphertext_hex[(MAX_INPUT * 2) + 1];
    char ad[MAX_INPUT + 1];

    uint8_t key[ASCON_KEY_SIZE];
    uint8_t nonce[ASCON_NONCE_SIZE];
    uint8_t tag[ASCON_TAG_SIZE];

    uint8_t ciphertext[MAX_INPUT];
    uint8_t plaintext[MAX_INPUT + 1];

    printf("\n========== DECRYPTION ==========\n");

    printf("\n--- CONTOH DATA ---\n");
    printf("Key        : 000102030405060708090A0B0C0D0E0F\n");
    printf("Nonce      : 101112131415161718191A1B1C1D1E1F\n");
    printf("AD         : UAS Kriptografi\n");
    printf("Gunakan Key, Nonce, AD, Ciphertext, dan Tag\n");
    printf("yang diperoleh dari hasil Encryption.\n");
    printf("--------------------------------\n\n");

    if (!read_input("Key (32 hex): ", key_hex, sizeof(key_hex)) ||
        !read_input("Nonce (32 hex): ", nonce_hex, sizeof(nonce_hex)) ||
        !read_input("Associated Data: ", ad, sizeof(ad)) ||
        !read_input("Ciphertext (hex): ", ciphertext_hex,
                    sizeof(ciphertext_hex)) ||
        !read_input("Authentication Tag (32 hex): ", tag_hex,
                    sizeof(tag_hex))) {
        printf("Input error.\n");
        return;
    }

    if (!hex_decode(key_hex, key, ASCON_KEY_SIZE) ||
        !hex_decode(nonce_hex, nonce, ASCON_NONCE_SIZE) ||
        !hex_decode(tag_hex, tag, ASCON_TAG_SIZE)) {
        printf("\nError: Key, Nonce, atau Tag tidak valid.\n");
        return;
    }

    size_t ciphertext_length = strlen(ciphertext_hex);

    if (ciphertext_length % 2 != 0 || ciphertext_length / 2 > MAX_INPUT) {
        printf("\nError: Panjang Ciphertext tidak valid.\n");
        return;
    }

    size_t ciphertext_bytes = ciphertext_length / 2;

    if (!hex_decode(ciphertext_hex, ciphertext, ciphertext_bytes)) {
        printf("\nError: Format Ciphertext tidak valid.\n");
        return;
    }

    size_t ad_length = strlen(ad);

    printf("\n========== DECRYPTION RESULT ==========\n");

    int valid = ascon_decrypt(key, nonce, (const uint8_t *)ad, ad_length,
                              ciphertext, ciphertext_bytes, tag, plaintext);

    if (valid) {
        plaintext[ciphertext_bytes] = '\0';

        printf("Authentication : VALID\n");
        printf("Plaintext      : %s\n", plaintext);

        print_hex("Plaintext (hex)", plaintext, ciphertext_bytes);
    } else {
        printf("Authentication : INVALID\n");
        printf("Decryption     : FAILED\n");
        printf("Plaintext      : NOT RELEASED\n");
    }
}

/* ================= MAIN MENU ================= */

int main(void) {
    char choice[16];

    while (1) {
        printf("\n");
        printf("====================================\n");
        printf("       ASCON-AEAD128 TOOL\n");
        printf("====================================\n");
        printf("1. Encryption\n");
        printf("2. Decryption\n");
        printf("3. Run Known Answer Test (KAT)\n");
        printf("0. Exit\n");
        printf("====================================\n");

        if (!read_input("Select menu: ", choice, sizeof(choice))) {
            break;
        }

        if (strcmp(choice, "1") == 0) {
            encryption_menu();
        } else if (strcmp(choice, "2") == 0) {
            decryption_menu();
        } else if (strcmp(choice, "3") == 0) {
            ascon_run_kat();
        } else if (strcmp(choice, "0") == 0) {
            printf("\nProgram terminated.\n");
            break;
        } else {
            printf("\nInvalid menu selection.\n");
        }
    }

    return 0;
}
