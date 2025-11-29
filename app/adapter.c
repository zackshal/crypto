#include "adapter.h"
#include "elgamal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
//получается прослойка между оконным приложением и реализацией Эль-Гамаля
typedef struct{
	ElGamalKeypair kp;
	int initialized;
} AdapterState;

static AdapterState G ={0};

static int ensure_init(void) { return G.initialized; }

static int write_all(FILE* f, const void* p, size_t n) { return fwrite(p,1,n,f)== n ? 1: 0; }

static int read_line(FILE* f, char* buf, size_t cap) { return fgets(buf, (int)cap, f) ? 1: 0; }


//генерация ключей 
int adapter_generate_keys(size_t min_bits){
	if (!elgamal_generate(min_bits, &G.kp)) return 0;
	G.initialized =1;
	return 1;
}
//задание ключей
int adapter_set_keys(uint64_t p, uint64_t g, uint64_t y, uint64_t x){
	G.kp.p=p;
	G.kp.g=g;
	G.kp.y=y;
	G.kp.x=x;
	G.initialized=1;
	return 1;
}
//доступ публичная часть ключа
int adapter_get_public(uint64_t* p, uint64_t* g, uint64_t* y){
	if (!ensure_init()) return 0;
	if (p) *p = G.kp.p;
	if (g) *g = G.kp.g;
	if (y) *y = G.kp.y;
	return 1;
}
//доступ запрос приватной части ключа
int adapter_get_private(uint64_t* x){
	if (!ensure_init()) return 0;
	if (x) *x = G.kp.x;
	return 1;
}
// сохранение  ключей из файла одна строка -> pg y x\n 
int adapter_save_keys(const char* path){
	if (!ensure_init()) return 0;
	FILE* f = fopen(path, "w");
	if (!f) return 0;
	int ok = fprintf(f, "%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
			G.kp.p, G.kp.g, G.kp.y, G.kp.x) > 0;
	fclose(f);
	return ok;
}

//загрузка ключей из файла -> p g y x
int adapter_load_keys(const char* path){
	FILE* f = fopen(path, "r");
	if (!f) return 0;
	uint64_t p,g,y,x;
	int ok = fscanf(f, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
			&p, &g, &y, &x)==4;
	fclose(f);
	if (!ok) return 0;
	G.kp.p = p; G.kp.g = g; G.kp.y=y; G.kp.x=x;
	G.initialized=1;
	return 1;
}

//Шифрование файла посимвольно -> на выходе пишем пары "a b" в текст
int adapter_encrypt_file(const char* in_path, const char* out_path){
	if (!ensure_init()) return 0;
	FILE* fin = fopen(in_path, "rb");
	if (!fin) return 0;
	FILE* fout = fopen(out_path, "w");
	if (!fout) { fclose(fin); return 0; }

	int ch, ok =1;
	while ((ch = fgetc(fin))!=EOF){
		uint64_t a,b;
		elgamal_encrypt_byte((unsigned char)ch, &G.kp, &a, &b);
		if (fprintf(fout, "%" PRIu64 " %" PRIu64 "\n", a, b) <=0){ ok =0; break;}
	}
	fclose(fin); fclose(fout);
	return ok;
}

//Дешифвроание файла из текстовых пар "а b" -> бинарный файл исходного файла
int adapter_decrypt_file(const char* in_path, const char* out_path){
	if (!ensure_init()) return 0;
	FILE* fin = fopen(in_path, "r");
	if (!fin) return 0;
	FILE* fout = fopen(out_path, "wb");
	if (!fout) { fclose(fin); return 0;}

	uint64_t a,b; int ok =1;
	while (fscanf(fin, "%" SCNu64 " %" SCNu64, &a, &b)==2){
		unsigned char m = elgamal_decrypt_byte(a,b,&G.kp);
		if (fputc((int)m , fout) == EOF) {ok =0; break;}
		int c; do { c=fgetc(fin); } while (c==' ' || c=='\t' || c=='\r' || c=='\n');
		if (c!=EOF) ungetc(c, fin);
	}
	fclose(fin); fclose(fout);
	return ok;	
}

//шифрование строки в сырой буфер с форматом пар -> [a_0,b_0][a_1,b_1]... caller-allocated: out_pairs >=2*len
int adapter_encrypt_string(const char* s, uint64_t* out_pairs, size_t* inout_pairs_len){
	if (!ensure_init() || !s || !out_pairs || !inout_pairs_len) return 0;
	size_t n = strlen(s);
	if (*inout_pairs_len < 2*n) return 0;
	for (size_t i=0;i<n;i++){
		uint64_t a,b;
		elgamal_encrypt_byte((uint8_t)s[i], &G.kp, &a, &b);
		out_pairs[2*i]=a;
		out_pairs[2*i+1] =b;
	}
	*inout_pairs_len=2*n;
	return 1;	
}

//дешифрование пар обратно в С-строку (0-терминируемая) caller-allocated должен иметь вместимость >=(pairs/2)+1
int adapter_decrypt_to_string(const uint64_t* pairs, size_t pairs_len, char* out){
	if (!ensure_init() || !pairs || !out || (pairs_len%2)!=0) return 0;
	size_t n = pairs_len/2;
	for (size_t i=0; i<n;i++){
		uint64_t a =pairs[2*i], b=pairs[2*i+1];
		out[i]=(char)elgamal_decrypt_byte(a,b,&G.kp);
	}
	out[n]='\0';
	return 1;
}
