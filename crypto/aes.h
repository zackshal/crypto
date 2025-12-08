// crypto/aes.h
#pragma once

#include <stdint.h>

#define AES_NB 4
#define AES_NK 4
#define AES_NR 10

// матрица состояния 4x4 байта
typedef uint8_t aes_state_t[4][4];

// контекст AES-128: все раундовые ключи
typedef struct {
    uint8_t round_keys[(AES_NR + 1) * 16]; // 11 * 16 = 176 байт
} aes128_ctx_t;

// тип шага для визуализации
typedef enum {
    AES_STEP_SUBBYTES,
    AES_STEP_SHIFTROWS,
    AES_STEP_MIXCOLUMNS,
    AES_STEP_ADDROUNDKEY
} aes_step_type_t;

// один шаг трейсинга
typedef struct {
    int round;                  // номер раунда
    aes_step_type_t step;       // тип шага
    aes_state_t before;         // состояние до шага
    aes_state_t after;          // состояние после шага
} aes_step_trace_t;

// инициализация контекста по 128-битному ключу
void aes128_init(aes128_ctx_t *ctx, const uint8_t key[16]);

// шифрование одного блока без трейсинга
void aes128_encrypt_block(const aes128_ctx_t *ctx,
                          const uint8_t in[16],
                          uint8_t out[16]);

// шифрование с записью шагов
int aes128_encrypt_block_traced(const aes128_ctx_t *ctx,
                                const uint8_t in[16],
                                uint8_t out[16],
                                aes_step_trace_t *trace_buf,
                                int max_steps,
                                int *out_steps);
// дешифрование 
void aes128_decrypt_block(const aes128_ctx_t *ctx,
                          const uint8_t in[16],
                          uint8_t out[16]);

