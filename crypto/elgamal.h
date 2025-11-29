#ifndef ELGAMAL_H
#define ELGAMAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C"{
#endif
// структура ключей для алгоритма Эль-Гамаля
typedef struct {
	uint64_t p, g, y, x; //p-простое число, g - первообразный корень - основание, y - публичный компонент y=g^x mod p, x- приватный ключ
} ElGamalKeypair;
//генерация ключей, min_bits - примерная битовая длина  p>=16
bool elgamal_generate(size_t min_bits, ElGamalKeypair* out);

//шифрование одного байта, где p>257
void elgamal_encrypt_byte(uint8_t m, const ElGamalKeypair* pub, uint64_t* a, uint64_t* b);

//дешифрование одного байта
uint8_t elgamal_decrypt_byte(uint64_t a, uint64_t b, const ElGamalKeypair* priv);


//функции для отладки вспомогательные
uint64_t mod_pow_u64(uint64_t base, uint64_t exp, uint64_t mod);
uint64_t mod_inv_u64(uint64_t a,uint64_t mod);

#ifdef __cplusplus
}
#endif

#endif // ELGAMAL_H
