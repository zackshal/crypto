#include "elgamal.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>

// Вспомогательные функции для модульных операций
static inline uint64_t mod_mul_u64(uint64_t a, uint64_t b, uint64_t mod) //inline - вставка тела функции на место вызова 
{
#if defined(__SIZEOF_INT128__)
    __uint128_t z = (__uint128_t)a * b;
    return (uint64_t)(z % mod);
#else
    // Фолбэк: безопасное умножение без переполнения (медленнее)
    uint64_t res = 0;
    a %= mod;
    while (b) {
        if (b & 1) res = (res + a) % mod;
        a = (2 * a) % mod;
        b >>= 1;
    }
    return res; // (a*b)mod(mod)
#endif
}

uint64_t mod_pow_u64(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t res = 1 % mod;
    base %= mod;
    while (exp) {
        if (exp & 1) res = mod_mul_u64(res, base, mod);
        base = mod_mul_u64(base, base, mod);
        exp >>= 1;
    }
    return res;//(base^exp)mod(mod)
}

static uint64_t egcd_u64(uint64_t a, uint64_t b, int64_t *x, int64_t *y)//расширенный алгоритм евклида a*x+b*y=gcd(a,b) -> gcd(a,mod)==1
// a-обратим и x -обратный по модулю нормировав его в [0..mod-1]
{
    if (b == 0) { *x = 1; *y = 0; return a; }
    int64_t x1, y1;
    uint64_t g = egcd_u64(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (int64_t)(a / b) * y1;
    return g;
}

uint64_t mod_inv_u64(uint64_t a, uint64_t mod) {
    int64_t x, y;
    uint64_t g = egcd_u64(a % mod, mod, &x, &y);
    if (g != 1) return 0; // обратного нет
    int64_t r = x % (int64_t)mod;
    if (r < 0) r += (int64_t)mod;
    return (uint64_t)r;//inv =(a^X)^(-1)mod p
}

// Генерация случайных чисел
static uint64_t rng_u64(void) //читать 64 бита из генератора для криптографии /dev/urandom
{
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        if (read(fd, &v, sizeof(v)) == (ssize_t)sizeof(v)) {
            close(fd);
            return v;
        }
        close(fd);
    }
    srand((unsigned)time(NULL) ^ getpid());
    return ((uint64_t)rand() << 32) ^ (uint64_t)rand();
}

static uint64_t uniform_u64(uint64_t lo, uint64_t hi) {
    uint64_t span = hi - lo + 1;
    uint64_t x;
    do { x = rng_u64(); } while (x == UINT64_MAX);
#if defined(__SIZEOF_INT128__)
    __uint128_t r = (__uint128_t)x % span;
    return lo + (uint64_t)r;
#else
    return lo + (x % span);
#endif //возвращает равномерное значение из диапазона. модуль по длине диапазона.
}

// Тест Миллера — Рабина для проверки простоты
static bool is_probable_prime(uint64_t n) {
    if (n < 2) return false;
    static const uint64_t small_primes[] = {
        2,3,5,7,11,13,17,19,23,29,31,37
    };
    for (size_t i = 0; i < sizeof(small_primes)/sizeof(small_primes[0]); ++i) {
        uint64_t p = small_primes[i];
        if (n % p == 0) return n == p;
    }
    uint64_t d = n - 1, s = 0;
    while ((d & 1) == 0) { d >>= 1; ++s; }

    uint64_t bases[] = {2, 3, 5, 7, 11, 13, 17};
    for (size_t i = 0; i < sizeof(bases)/sizeof(bases[0]); ++i) {
        uint64_t a = bases[i] % n;
        if (a == 0) continue;
        uint64_t x = mod_pow_u64(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool witness = true;
        for (uint64_t r = 1; r < s; ++r) {
            x = mod_mul_u64(x, x, n);
            if (x == n - 1) { witness = false; break; }
        }
        if (witness) return false;
    }
    return true;
}

static uint64_t next_prime_bits(size_t bits) {
    if (bits < 9) bits = 9;
    uint64_t min = (bits >= 63) ? (1ULL << 62) : (1ULL << (bits-1));
    uint64_t n = (rng_u64() | min) | 1ULL; // гарантируем нечётность
    for (;;) {
        if (is_probable_prime(n)) return n;
        n += 2;
    }
}

// Поиск первообразного корня g по модулю p
static size_t factorize_u64(uint64_t n, uint64_t* factors, size_t maxf) {
    size_t k = 0;
    while ((n & 1) == 0 && k < maxf) { factors[k++] = 2; n >>= 1; }
    for (uint64_t f = 3; f * f <= n && k < maxf; f += 2) {
        while (n % f == 0 && k < maxf) { factors[k++] = f; n /= f; }
    }
    if (n > 1 && k < maxf) factors[k++] = n;

    // удаляем дубликаты
    for (size_t i = 0; i < k; i++) {
        for (size_t j = i + 1; j < k; ) {
            if (factors[j] == factors[i]) {
                for (size_t t = j + 1; t < k; t++) factors[t-1] = factors[t];
                k--;
            } else j++;
        }
    }
    return k;
}

static uint64_t primitive_root(uint64_t p) {
    uint64_t phi = p - 1;
    uint64_t factors[64];
    size_t nf = factorize_u64(phi, factors, 64);
    for (;;) {
        uint64_t g = uniform_u64(2, p - 2);
        bool ok = true;
        for (size_t i = 0; i < nf; i++) {
            if (mod_pow_u64(g, phi / factors[i], p) == 1) {
                ok = false; break;
            }
        }
        if (ok) return g;
    }
}

// Генерация ключей
bool elgamal_generate(size_t min_bits, ElGamalKeypair* out) {
    if (!out) return false;
    if (min_bits < 16) min_bits = 16;
    uint64_t p;
    do { p = next_prime_bits(min_bits); } while (p <= 257);
    uint64_t g = primitive_root(p);
    uint64_t x = uniform_u64(2, p - 2);       // приватный
    uint64_t y = mod_pow_u64(g, x, p);        // публичный
    out->p = p; out->g = g; out->x = x; out->y = y;
    return true;
}

// Шифрование и дешифрование байта
void elgamal_encrypt_byte(uint8_t m, const ElGamalKeypair* pub, uint64_t* a, uint64_t* b) {
    uint64_t p = pub->p, g = pub->g, y = pub->y;
    uint64_t k = uniform_u64(2, p - 2);
    uint64_t A = mod_pow_u64(g, k, p);
    uint64_t B = mod_mul_u64(mod_pow_u64(y, k, p), (uint64_t)m, p);
    *a = A; *b = B;
}

uint8_t elgamal_decrypt_byte(uint64_t a, uint64_t b, const ElGamalKeypair* priv) {
    uint64_t p = priv->p, x = priv->x;
    uint64_t s = mod_pow_u64(a, x, p);
    uint64_t inv = mod_inv_u64(s, p);
    uint64_t m = mod_mul_u64(b, inv, p);
    return (uint8_t)m;
}
