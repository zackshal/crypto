#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "../crypto/aes.h"

static void print_block_hex(const char *label, const uint8_t b[16]) {
    printf("%s: ", label);
    for (int i = 0; i < 16; ++i)
        printf("%02X", b[i]);
    printf("\n");
}

static void print_block_hex_spaced(const char *label, const uint8_t b[16]) {
    printf("%s: ", label);
    for (int i = 0; i < 16; ++i)
        printf("%02X%c", b[i], (i==15)?'\n':' ');
}

int main(void) {
    // Тест-вектор из FIPS-197
    uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,
        0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,
        0x09,0xcf,0x4f,0x3c
    };

    uint8_t in[16] = {
        0x32,0x43,0xf6,0xa8,
        0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,
        0xe0,0x37,0x07,0x34
    };

    uint8_t expected[16] = {
        0x39,0x25,0x84,0x1d,
        0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,
        0x19,0x6a,0x0b,0x32
    };

    uint8_t out[16];
    uint8_t dec[16];

    aes128_ctx_t ctx;
    aes128_init(&ctx, key);

    printf("=== AES-128 lab demo ===\n\n");

    print_block_hex_spaced("Key        ", key);
    print_block_hex_spaced("Plaintext  ", in);
    printf("\n");

    // Печать раундовых ключей K0..K10
    printf("Round keys (K0..K10):\n");
    for (int r = 0; r <= AES_NR; ++r) {
        char lbl[16];
        snprintf(lbl, sizeof(lbl), "K%-2d", r);
        const uint8_t *rk = ctx.round_keys + 16*r;
        print_block_hex_spaced(lbl, rk);
    }
    printf("\n");

    // Шифрование
    aes128_encrypt_block(&ctx, in, out);
    print_block_hex_spaced("Ciphertext ", out);
    print_block_hex_spaced("Expected   ", expected);
    printf("Encrypt match: %s\n\n",
           (memcmp(out, expected, 16) == 0) ? "YES" : "NO");

    // Дешифрование
    aes128_decrypt_block(&ctx, out, dec);
    print_block_hex_spaced("Decrypted  ", dec);
    printf("Decrypt match original: %s\n",
           (memcmp(dec, in, 16) == 0) ? "YES" : "NO");

    return 0;
}

