#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "elgamal.h"

static int save_keys(const char* path, const ElGamalKeypair* k) {
    FILE* f = fopen(path, "w");
    if (!f) { perror(path); return 0; }
    int ok = fprintf(f, "%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                     k->p, k->g, k->y, k->x) > 0;
    fclose(f);
    return ok;
}

static int load_keys(const char* path, ElGamalKeypair* k) {
    FILE* f = fopen(path, "r");
    if (!f) { perror(path); return 0; }
    int ok = fscanf(f, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                    &k->p, &k->g, &k->y, &k->x) == 4;
    fclose(f);
    if (!ok) {
        fprintf(stderr, "Bad key file format: %s\n", path);
        return 0;
    }
    return 1;
}

static int encrypt_file(const char* in_path, const char* out_path, const ElGamalKeypair* pub) {
    FILE* fin = fopen(in_path, "rb");
    if (!fin) { perror(in_path); return 0; }
    FILE* fout = fopen(out_path, "w");
    if (!fout) { perror(out_path); fclose(fin); return 0; }

    int ch; int ok = 1;
    while ((ch = fgetc(fin)) != EOF) {
        uint64_t a, b;
        elgamal_encrypt_byte((unsigned char)ch, pub, &a, &b);
        if (fprintf(fout, "%" PRIu64 " %" PRIu64 "\n", a, b) <= 0) { ok = 0; break; }
    }
    fclose(fin); fclose(fout);
    return ok;
}

static int decrypt_file(const char* in_path, const char* out_path, const ElGamalKeypair* priv) {
    FILE* fin = fopen(in_path, "r");
    if (!fin) { perror(in_path); return 0; }
    FILE* fout = fopen(out_path, "wb");
    if (!fout) { perror(out_path); fclose(fin); return 0; }

    uint64_t a, b; int ok = 1;
    while (fscanf(fin, "%" SCNu64 " %" SCNu64, &a, &b) == 2) {
        unsigned char m = elgamal_decrypt_byte(a, b, priv);
        if (fputc((int)m, fout) == EOF) { ok = 0; break; }
        // съедаем хвостовые пробельные символы между парами (если есть)
        int c; do { c = fgetc(fin); } while (c==' ' || c=='\t' || c=='\r' || c=='\n');
        if (c != EOF) ungetc(c, fin);
    }
    fclose(fin); fclose(fout);
    return ok;
}

static void usage(const char* prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s                     # default: gen keys, enc ascii.txt -> ciphertext.txt, dec -> roundtrip.txt\n"
        "  %s genkeys [bits] [keys.txt]\n"
        "  %s enc <in> <out> <keys.txt>\n"
        "  %s dec <in> <out> <keys.txt>\n",
        prog, prog, prog, prog);
}

int main(int argc, char** argv) {
    if (argc == 1) {
        // По умолчанию: «всё в одном»
        ElGamalKeypair kp;
        if (!elgamal_generate(32, &kp)) {
            fprintf(stderr, "Key generation failed\n");
            return 1;
        }
        puts("Generated keys:");
        printf("p=%" PRIu64 "\n", kp.p);
        printf("g=%" PRIu64 "\n", kp.g);
        printf("y=%" PRIu64 " (public)\n", kp.y);
        printf("x=%" PRIu64 " (private)\n", kp.x);

        const char* keys_path = "keys.txt";
        if (!save_keys(keys_path, &kp)) {
            fprintf(stderr, "Failed to save keys to %s\n", keys_path);
            return 1;
        }
        puts("Saved keys to keys.txt");

        const char* in_path  = "ascii.txt";
        const char* enc_path = "ciphertext.txt";
        const char* dec_path = "roundtrip.txt";

        puts("Encrypting ascii.txt -> ciphertext.txt ...");
        if (!encrypt_file(in_path, enc_path, &kp)) {
            fprintf(stderr, "Encryption failed\n");
            return 1;
        }
        puts("Decrypting ciphertext.txt -> roundtrip.txt ...");
        if (!decrypt_file(enc_path, dec_path, &kp)) {
            fprintf(stderr, "Decryption failed\n");
            return 1;
        }
        puts("Done.");
        return 0;
    }

    // Режимы CLI
    if (argc >= 2 && strcmp(argv[1], "genkeys") == 0) {
        size_t bits = (argc >= 3) ? (size_t)strtoul(argv[2], NULL, 10) : 32;
        const char* out_path = (argc >= 4) ? argv[3] : "keys.txt";
        ElGamalKeypair kp;
        if (!elgamal_generate(bits, &kp)) {
            fprintf(stderr, "Key generation failed\n");
            return 1;
        }
        if (!save_keys(out_path, &kp)) {
            fprintf(stderr, "Failed to save keys to %s\n", out_path);
            return 1;
        }
        printf("Keys saved to %s (p=%" PRIu64 ", g=%" PRIu64 ", y=%" PRIu64 ", x=%" PRIu64 ")\n",
               out_path, kp.p, kp.g, kp.y, kp.x);
        return 0;
    }

    if (argc == 5 && strcmp(argv[1], "enc") == 0) {
        const char* in_path  = argv[2];
        const char* out_path = argv[3];
        const char* key_path = argv[4];
        ElGamalKeypair kp;
        if (!load_keys(key_path, &kp)) return 1;
        if (!encrypt_file(in_path, out_path, &kp)) {
            fprintf(stderr, "Encryption failed\n");
            return 1;
        }
        puts("Encryption OK");
        return 0;
    }

    if (argc == 5 && strcmp(argv[1], "dec") == 0) {
        const char* in_path  = argv[2];
        const char* out_path = argv[3];
        const char* key_path = argv[4];
        ElGamalKeypair kp;
        if (!load_keys(key_path, &kp)) return 1;
        if (!decrypt_file(in_path, out_path, &kp)) {
            fprintf(stderr, "Decryption failed\n");
            return 1;
        }
        puts("Decryption OK");
        return 0;
    }

    usage(argv[0]);
    return 1;
}
