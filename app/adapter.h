#pragma once
#include <stdint.h>
#include <stddef.h>

int  adapter_generate_keys(size_t min_bits);
int  adapter_set_keys(uint64_t p, uint64_t g, uint64_t y, uint64_t x);
int  adapter_get_public(uint64_t* p, uint64_t* g, uint64_t* y);
int  adapter_get_private(uint64_t* x);
int  adapter_save_keys(const char* path);
int  adapter_load_keys(const char* path);
int  adapter_encrypt_file(const char* in_path, const char* out_path);
int  adapter_decrypt_file(const char* in_path, const char* out_path);
int  adapter_encrypt_string(const char* s, uint64_t* out_pairs, size_t* inout_pairs_len);
int  adapter_decrypt_to_string(const uint64_t* pairs, size_t pairs_len, char* out);
