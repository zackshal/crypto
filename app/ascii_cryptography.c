// app/ascii_cryptography.c — ASCII-Алиса и Боб: DH + ElGamal анимация (X11)
#define _POSIX_C_SOURCE 199309L
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include "elgamal.h"
#include "adapter.h"
#include "aes.h"

#define TARGET_FPS 30

typedef struct {
    Display *dpy;
    int screen;
    Window win;
    GC gc;
    XFontStruct *font;
    unsigned int win_w, win_h;
    unsigned int cell_w, cell_h;
    Pixmap backbuf;
} App;

static void nsleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void recreate_backbuffer(App *a) {
    if (a->backbuf) XFreePixmap(a->dpy, a->backbuf);
    a->backbuf = XCreatePixmap(a->dpy, a->win, a->win_w, a->win_h,
                               DefaultDepth(a->dpy, a->screen));
}

static const char *SPR_ALICE[] = { "  O  ", " /|> ", " / \\ " };
static const int SPR_ALICE_W=5, SPR_ALICE_H=3;
static const char *SPR_BOB[]   = { "  O  ", " <|\\ ", " / \\ " };
static const int SPR_BOB_W=5,   SPR_BOB_H=3;
static const char *SPR_KEY[]   = { "<=o=>" };
static const int SPR_KEY_W=5,   SPR_KEY_H=1;

static void clear_lines(char **lines, int rows, int cols, char ch){
    for (int r=0; r<rows; ++r){ memset(lines[r], ch, cols); lines[r][cols]='\0'; }
}
static void draw_border(char **lines, int rows, int cols, char ch){
    if (rows<1 || cols<1) return;
    for (int c=0;c<cols;++c){ lines[0][c]=ch; if (rows>1) lines[rows-1][c]=ch; }
    for (int r=0;r<rows;++r){ lines[r][0]=ch; if (cols>1) lines[r][cols-1]=ch; }
}
static void blit_sprite(char **lines, int rows, int cols, int dx, int dy,
                        const char **spr, int sw, int sh){
    if (dx>=cols || dy>=rows || dx+sw<=0 || dy+sh<=0) return;
    for (int y=0;y<sh;++y){ int ry=dy+y; if (ry<0||ry>=rows) continue;
        for (int x=0;x<sw;++x){ int rx=dx+x; if (rx<0||rx>=cols) continue;
            char ch=spr[y][x]; if (ch!=' ') lines[ry][rx]=ch; } }
}
static void blit_text(char **lines, int rows, int cols, int x, int y, const char *s){
    if ((unsigned)y >= (unsigned)rows) return;
    int i=0; if (x<0){ i=-x; x=0; }
    for (; s[i] && x<cols; ++i, ++x) lines[y][x]=s[i];
}
static const char *aes_step_name(aes_step_type_t step) {
    switch (step) {
        case AES_STEP_SUBBYTES:    return "SubBytes";
        case AES_STEP_SHIFTROWS:   return "ShiftRows";
        case AES_STEP_MIXCOLUMNS:  return "MixColumns";
        case AES_STEP_ADDROUNDKEY: return "AddRoundKey";
        default: return "?";
    }
}

static void blit_aes_state(char **lines, int rows, int cols,
                           int x, int y,
                           const aes_state_t state,
                           const aes_state_t *prev)
{
    char buf[8];

    for (int r = 0; r < 4; ++r) {
        int ly = y + r;
        if ((unsigned)ly >= (unsigned)rows) continue;
        int lx = x;

        for (int c = 0; c < 4; ++c) {
            if ((unsigned)lx >= (unsigned)cols) break;

            uint8_t v = state[r][c];
            int changed = 0;
            if (prev)
                changed = (v != (*prev)[r][c]);

            if (changed)
                snprintf(buf, sizeof(buf), "[%02X]", v);
            else
                snprintf(buf, sizeof(buf), " %02X ", v);

            blit_text(lines, rows, cols, lx, ly, buf);
            lx += 5; // " xx "
        }
    }
}

static void blit_block_hex(char **lines, int rows, int cols,
                           int x, int y,
                           const uint8_t b[16])
{
    if ((unsigned)y >= (unsigned)rows) return;
    char buf[3*16 + 1]; // "XX " * 16
    int pos = 0;
    for (int i = 0; i < 16; ++i) {
        int n = snprintf(buf + pos, sizeof(buf) - pos, "%02X", b[i]);
        pos += n;
        if (i != 15 && pos < (int)sizeof(buf)-1) {
            buf[pos++] = ' ';
        }
    }
    buf[pos] = '\0';
    blit_text(lines, rows, cols, x, y, buf);
}


typedef struct {
    uint64_t p,g;
    uint64_t xA,yA,xB,yB,sA,sB;
    ElGamalKeypair eg;
    uint8_t m_demo;
    uint64_t a_demo,b_demo;
    int file_encrypted;
    char*  file_content;
    uint64_t* file_cipher_pairs;
    size_t file_cipher_len;
} Demo;

typedef enum {
    MODE_ELGAMAL = 0,
    MODE_AES     = 1
} DemoMode;

typedef struct {
    aes128_ctx_t ctx;
    aes_step_trace_t steps[64]; // трейс шагов AES

    int nsteps;
    int current_step;

    uint8_t key[16];
    uint8_t pt[16];
    uint8_t ct[16];
    uint8_t dec[16];
    int enc_ok;
    int dec_ok;
    int dec_computed;

    int current_rk; // какой round key сейчас показываем (0..AES_NR)
} AESDemo;

static void aesdemo_init(AESDemo *d) {
    memset(d, 0, sizeof(*d));
    // тот же тест-вектор, что и в aes_demo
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
    // сохраняем исходные данные в демо
    memcpy(d->key, key, 16);
    memcpy(d->pt,  in,  16);
    // инициализация контекста и round keys
    aes128_init(&d->ctx, key);
    // encrypt
    aes128_encrypt_block(&d->ctx, in, out);
    memcpy(d->ct, out, 16);
    d->enc_ok = (memcmp(out, expected, 16) == 0);
    // decrypt
    aes128_decrypt_block(&d->ctx, out, dec);
    memcpy(d->dec, dec, 16);
    d->dec_ok = (memcmp(dec, in, 16) == 0);
    // трейс шагов
    d->nsteps = 0;
    d->current_step = 0;
    aes128_encrypt_block_traced(&d->ctx,
                                in,
                                out,
                                d->steps,
                                (int)(sizeof(d->steps)/sizeof(d->steps[0])),
                                &d->nsteps);
    // начнём показывать round key с K0
    d->current_rk = 0;
}


static void demo_init(Demo* d){
    memset(d, 0, sizeof(*d));
    ElGamalKeypair tmp; elgamal_generate(16, &tmp);
    d->file_encrypted = 0;
    d->file_content = NULL;
    d->file_cipher_pairs = NULL;
    d->file_cipher_len = 0;
    d->p = tmp.p; d->g = tmp.g;
    d->xA = (2 + (tmp.x % (d->p-3))); d->yA = mod_pow_u64(d->g, d->xA, d->p);
    d->xB = (5 + (tmp.y % (d->p-7))); if (d->xB >= d->p-1) d->xB = d->p-2;
    d->yB = mod_pow_u64(d->g, d->xB, d->p);
    d->sA = mod_pow_u64(d->yB, d->xA, d->p);
    d->sB = mod_pow_u64(d->yA, d->xB, d->p);
    d->eg.p = d->p; d->eg.g = d->g;
    d->eg.x = (11 + (tmp.x % (d->p-13))); if (d->eg.x >= d->p-1) d->eg.x = d->p-2;
    d->eg.y = mod_pow_u64(d->eg.g, d->eg.x, d->eg.p);
    d->m_demo = 'A';
    elgamal_encrypt_byte(d->m_demo, &d->eg, &d->a_demo, &d->b_demo);
    // adapter_set_keys(d->eg.p, d->eg.g, d->eg.y, d->eg.x);
}

static void fill_ascii_elgamal(char **lines, int rows, int cols, int t, Demo* d){
    clear_lines(lines, rows, cols, ' ');
    draw_border(lines, rows, cols, '#');
    if (rows<6 || cols<40){ blit_text(lines, rows, cols, 1,1, "Resize bigger, please."); return; }
    int mid_y=rows/2 - SPR_ALICE_H/2;
    int alice_x=2,             alice_y=mid_y;
    int bob_x=cols-SPR_BOB_W-2, bob_y=mid_y;
    blit_sprite(lines, rows, cols, alice_x, alice_y, SPR_ALICE, SPR_ALICE_W, SPR_ALICE_H);
    blit_sprite(lines, rows, cols, bob_x, bob_y, SPR_BOB, SPR_BOB_W, SPR_BOB_H);
    blit_text(lines, rows, cols, 2,1, "ASCII crypto demo [TAB] AES mode  [R] reroll  [Q/ESC] quit [E] encrypt file");

    const int PH_DUR=150; int phase=(t/PH_DUR)%6;
    char buf[256];
    int alice_hand_x=alice_x+3, alice_hand_y=alice_y+1;
    int bob_hand_x=bob_x+1,     bob_hand_y=bob_y+1;
    (void)bob_hand_y;

    snprintf(buf, sizeof(buf), "p=%" PRIu64 ", g=%" PRIu64, d->p, d->g);
    blit_text(lines, rows, cols, 2, rows-2, buf);

    if (phase==0){
        blit_text(lines, rows, cols, 2,3, "Phase 0: publish p, g");
        blit_text(lines, rows, cols, 2,4, "Alice picks xA, Bob picks xB");
    } else if (phase==1){
        blit_text(lines, rows, cols, 2,3, "Phase 1: Alice -> Bob : yA = g^xA mod p");
        snprintf(buf, sizeof(buf), "yA=%" PRIu64, d->yA); blit_text(lines, rows, cols, 2,4, buf);
        float t01=(float)(t%PH_DUR)/(float)PH_DUR;
        int key_x=(int)((1.0f-t01)*alice_hand_x + t01*bob_hand_x + 0.5f) - SPR_KEY_W/2;
        blit_sprite(lines, rows, cols, key_x, alice_hand_y, SPR_KEY, SPR_KEY_W, SPR_KEY_H);
    } else if (phase==2){
        blit_text(lines, rows, cols, 2,3, "Phase 2: Bob -> Alice : yB = g^xB mod p");
        snprintf(buf, sizeof(buf), "yB=%" PRIu64, d->yB); blit_text(lines, rows, cols, 2,4, buf);
        float t01=(float)(t%PH_DUR)/(float)PH_DUR;
        int key_x=(int)((1.0f-t01)*bob_hand_x + t01*alice_hand_x + 0.5f) - SPR_KEY_W/2;
        blit_sprite(lines, rows, cols, key_x, bob_hand_y, SPR_KEY, SPR_KEY_W, SPR_KEY_H);
    } else if (phase==3){
        blit_text(lines, rows, cols, 2,3, "Phase 3: derive shared secret s");
        snprintf(buf, sizeof(buf), "sA = yB^xA mod p = %" PRIu64, d->sA); blit_text(lines, rows, cols, 2,4, buf);
        snprintf(buf, sizeof(buf), "sB = yA^xB mod p = %" PRIu64, d->sB); blit_text(lines, rows, cols, 2,5, buf);
        blit_text(lines, rows, cols, 2,6, (d->sA==d->sB) ? "OK: sA == sB" : "!!! mismatch");
    } else if (phase==4) {
        blit_text(lines, rows, cols, 2,3, "Phase 4: ElGamal encrypt 1 byte (m='A')");
        snprintf(buf, sizeof(buf), "Public (p,g,y)=(%" PRIu64 ",%" PRIu64 ",%" PRIu64 "), x=%" PRIu64,
                 d->eg.p, d->eg.g, d->eg.y, d->eg.x); blit_text(lines, rows, cols, 2,4, buf);
        snprintf(buf, sizeof(buf), "Cipher (a,b)=(%" PRIu64 ",%" PRIu64 ")", d->a_demo, d->b_demo);
        blit_text(lines, rows, cols, 2,5, buf);
        float t01=(float)(t%PH_DUR)/(float)PH_DUR;
        int left_to_right=((t/PH_DUR)%2)==0;
        int sx= left_to_right ? alice_hand_x : bob_hand_x;
        int tx=!left_to_right ? alice_hand_x : bob_hand_x;
        int key_x=(int)((1.0f-t01)*sx + t01*tx + 0.5f) - SPR_KEY_W/2;
        int key_y= left_to_right ? alice_hand_y : bob_hand_y;
        blit_sprite(lines, rows, cols, key_x, key_y, SPR_KEY, SPR_KEY_W, SPR_KEY_H);
        int ty=key_y-1; if (ty<1) ty=key_y+1;
        char mini[128]; snprintf(mini, sizeof(mini), "a=%" PRIu64, d->a_demo);
        blit_text(lines, rows, cols, key_x - (int)strlen(mini)/2, ty, mini);
    } else if (phase==5) {
        blit_text(lines, rows, cols, 2,3, "Phase 5: File encryption - data/ascii.txt");
        if (!d->file_encrypted){ 
            blit_text(lines, rows, cols, 2, 5, "Press [E] to encrypt ascii.txt");
        } else { 
            blit_text(lines, rows, cols, 2, 5, "File encrypted successfully!");
            blit_text(lines, rows, cols, 2, 6, "First encrypted pair:");
            char buf[128];
            snprintf(buf, sizeof(buf), "a=%" PRIu64 " b=%" PRIu64, d->file_cipher_pairs[0], d->file_cipher_pairs[1]);
            blit_text(lines,rows,cols, 2, 7, buf);
        }
    }
}

static void fill_ascii_aes(char **lines, int rows, int cols, AESDemo *aesdemo)
{
    clear_lines(lines, rows, cols, ' ');
    draw_border(lines, rows, cols, '#');
    blit_text(lines, rows, cols, 2, 1,
              "AES-128 demo  [TAB] ElGamal  [R] reset  [Space] next step  [N/P] next/prev key  [Q/ESC] quit");
    if (rows < 18 || cols < 80) {
        blit_text(lines, rows, cols, 2, 3, "Resize window for AES view (>=80x18)");
        return;
    }

    // блок: key / pt / ct / dec
    blit_text(lines, rows, cols, 2, 3, "Key:        ");
    blit_block_hex(lines, rows, cols, 15, 3, aesdemo->key);

    blit_text(lines, rows, cols, 2, 4, "Plaintext:  ");
    blit_block_hex(lines, rows, cols, 15, 4, aesdemo->pt);

    blit_text(lines, rows, cols, 2, 5, "Ciphertext: ");
    blit_block_hex(lines, rows, cols, 15, 5, aesdemo->ct);

    blit_text(lines, rows, cols, 2, 6, "Decrypted:  ");
    if (aesdemo->dec_computed) {
	    blit_block_hex(lines, rows, cols, 15, 6, aesdemo->dec);
    } else {
	    blit_text(lines, rows, cols, 15, 6, "<press D to decrypt>");
    }

    char status[64];
    if (aesdemo->dec_computed) {
	    snprintf(status, sizeof(status), "Enc: %s   Dec: %s",
			    aesdemo->enc_ok ? "OK" : "FAIL",
			    aesdemo->dec_ok ? "OK" : "FAIL");
    } else {
	    snprintf(status, sizeof(status), "Enc: %s   Dec: (not run)",
			    aesdemo->enc_ok ? "OK" : "FAIL");
    }
    blit_text(lines, rows, cols, 2, 7, status);

    // блок: round key K_r
    if (aesdemo->current_rk < 0) aesdemo->current_rk = 0;
    if (aesdemo->current_rk > AES_NR) aesdemo->current_rk = AES_NR;

    char rk_lbl[32];
    snprintf(rk_lbl, sizeof(rk_lbl), "Round key K%d:", aesdemo->current_rk);
    blit_text(lines, rows, cols, 2, 9, rk_lbl);

    const uint8_t *rk = aesdemo->ctx.round_keys + 16*aesdemo->current_rk;
    blit_block_hex(lines, rows, cols, 18, 9, rk);

    // блок: шаг AES (матрицы состояния) 
    if (aesdemo->nsteps <= 0) {
        blit_text(lines, rows, cols, 2, 11, "No steps recorded");
        return;
    }

    if (aesdemo->current_step >= aesdemo->nsteps)
        aesdemo->current_step = aesdemo->nsteps - 1;

    aes_step_trace_t *st = &aesdemo->steps[aesdemo->current_step];

    char header[128];
    snprintf(header, sizeof(header),
             "Round %d, step: %s (%d/%d)",
             st->round,
             aes_step_name(st->step),
             aesdemo->current_step + 1,
             aesdemo->nsteps);

    blit_text(lines, rows, cols, 2, 11, header);

    blit_text(lines, rows, cols, 4, 13, "Before:");
    blit_text(lines, rows, cols, cols/2, 13, "After:");

    int left_x  = 4;
    int right_x = cols / 2;

    blit_aes_state(lines, rows, cols, left_x,  15, st->before, NULL);
    blit_aes_state(lines, rows, cols, right_x, 15, st->after,  &st->before);
}


static void render(App *a, char **lines, int rows, int cols){
    (void)cols;
    XSetForeground(a->dpy, a->gc, BlackPixel(a->dpy, a->screen));
    XFillRectangle(a->dpy, a->backbuf, a->gc, 0,0,a->win_w,a->win_h);
    XSetForeground(a->dpy, a->gc, WhitePixel(a->dpy, a->screen));
    int ascent=a->font->ascent;
    for (int r=0;r<rows;++r){
        int x=0, y=r*a->cell_h + ascent;
	XDrawImageString(a->dpy, a->backbuf, a->gc, x, y, lines[r], (int)strlen(lines[r]));
    }
    XCopyArea(a->dpy, a->backbuf, a->win, a->gc, 0,0,a->win_w,a->win_h, 0,0);
    XFlush(a->dpy);
}

typedef struct {
	char *buf; //содержимое data/ascii.txt
	size_t len, cap;
	FILE  *flog;	//лог пар 
	uint64_t last_a, last_b; //рисовка на экране
} InputLive;

int main(void)
{
    InputLive in ={0};
    if (!adapter_load_keys("keys.txt")){
    	adapter_generate_keys(32);
	adapter_save_keys("keys.txt");
    }
    in.cap=1024;
    in.buf=(char*)malloc(in.cap);
    in.len=0;
    in.buf[0]='\0';
    in.flog=fopen("cipher_text_gui.txt", "w");
	
    App a={0};
    a.dpy = XOpenDisplay(NULL);
    if (!a.dpy){ fprintf(stderr,"Cannot open display\n"); return 1; }
    a.screen = DefaultScreen(a.dpy);
    a.win_w=900; a.win_h=600;
    a.win = XCreateSimpleWindow(a.dpy, RootWindow(a.dpy, a.screen), 100,100, a.win_w,a.win_h, 1,
                                BlackPixel(a.dpy,a.screen), BlackPixel(a.dpy,a.screen));
    XSelectInput(a.dpy, a.win, ExposureMask|KeyPressMask|StructureNotifyMask);
    Atom wm_delete = XInternAtom(a.dpy, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(a.dpy, a.win, &wm_delete, 1);
    XMapWindow(a.dpy, a.win);

    a.font = XLoadQueryFont(a.dpy, "9x15");
    if (!a.font) a.font = XLoadQueryFont(a.dpy, "fixed");
    if (!a.font){ fprintf(stderr,"Failed to load monospace font\n"); return 1; }
    a.gc = XCreateGC(a.dpy, a.win, 0, NULL);
    XSetFont(a.dpy, a.gc, a.font->fid);
    a.cell_w = (unsigned int)a.font->max_bounds.width;
    a.cell_h = (unsigned int)(a.font->ascent + a.font->descent);

    int cols = a.win_w / a.cell_w; if (cols<1) cols=1;
    int rows = a.win_h / a.cell_h; if (rows<1) rows=1;
    char **lines = (char**)malloc(rows * sizeof(char*));
    for (int r=0;r<rows;++r){ lines[r]=(char*)malloc(cols+1); memset(lines[r],' ',cols); lines[r][cols]='\0'; }
    recreate_backbuffer(&a);

    Demo demo;
    demo_init(&demo);

    DemoMode mode = MODE_ELGAMAL;
    AESDemo aesdemo;
    aesdemo_init(&aesdemo);

    int running=1, t=0; const long frame_ms=1000/TARGET_FPS;
            while (running){
            while (XPending(a.dpy)){
                XEvent e;
                XNextEvent(a.dpy, &e);
                switch (e.type){
                    case ConfigureNotify: {
                        XConfigureEvent *ce = (XConfigureEvent*)&e;
                        if ((unsigned)ce->width != a.win_w || (unsigned)ce->height != a.win_h){
                            a.win_w = ce->width;
                            a.win_h = ce->height;
                            int new_cols = a.win_w / a.cell_w;
                            if (new_cols < 1) new_cols = 1;
                            int new_rows = a.win_h / a.cell_h;
                            if (new_rows < 1) new_rows = 1;
                            for (int r = 0; r < rows; ++r)
                                free(lines[r]);
                            free(lines);
                            rows  = new_rows;
                            cols  = new_cols;
                            lines = (char**)malloc(rows * sizeof(char*));
                            for (int r = 0; r < rows; ++r){
                                lines[r] = (char*)malloc(cols+1);
                                memset(lines[r], ' ', cols);
                                lines[r][cols] = '\0';
                            }
                            recreate_backbuffer(&a);
                        }
                    } break;
                    case KeyPress: {
                        KeySym sym;
                        char sbuf[8] = {0};
                        int n = XLookupString(&e.xkey, sbuf, sizeof(sbuf)-1, &sym, NULL);
                        if (sym == XK_Escape || sym == XK_q || sym == XK_Q) {
                            running = 0;
                            break;
                        }
                        if (sym == XK_Tab) {
                            mode = (mode == MODE_ELGAMAL) ? MODE_AES : MODE_ELGAMAL;
                            break;
                        }
                        if (mode == MODE_ELGAMAL) {
                            if (sym == XK_r || sym == XK_R) {
                                adapter_generate_keys(32);
                                adapter_save_keys("keys.txt");
                                demo_init(&demo);
                                break;
                            }
                            if (sym == XK_e || sym == XK_E) {
                                adapter_encrypt_file("data/ascii.txt", "cipher_text_gui.txt");
                                demo.file_encrypted = 1;
                                FILE *f = fopen("cipher_text_gui.txt", "r");
                                if (f) {
                                    if (demo.file_cipher_pairs)
                                        free(demo.file_cipher_pairs);
                                    demo.file_cipher_pairs = malloc(2 * sizeof(uint64_t));
                                    if (fscanf(f, "%" SCNu64 " %" SCNu64,
                                            &demo.file_cipher_pairs[0],
                                            &demo.file_cipher_pairs[1]) == 2) {
                                        demo.file_cipher_len = 2;
                                    }
                                    fclose(f);
                                }
                                break;
                            }
                            if (sym == XK_Return || sym == XK_KP_Enter) {
                                if (in.len < in.cap - 1) {
                                    in.buf[in.len++] = '\n';
                                    in.buf[in.len]   = '\0';
                                }
                                break;
                            }
                            if (sym == XK_BackSpace) {
                                if (in.len > 0) {
                                    in.buf[--in.len] = '\0';
                                }
                                break;
                            }
                            // печать символов с live-шифрованием
                            if (n > 0 && sbuf[0] >= 0x20 && sbuf[0] <= 0x7E) {
                                if (in.len < in.cap - 1) {
                                    char ch = sbuf[0];
                                    in.buf[in.len++] = ch;
                                    in.buf[in.len]   = '\0';

                                    uint64_t pairs[2];
                                    size_t   plen = 2;
                                    char s1[2] = { ch, '\0' };
                                    if (adapter_encrypt_string(s1, pairs, &plen)) {
                                        in.last_a = pairs[0];
                                        in.last_b = pairs[1];
                                        if (in.flog)
                                            fprintf(in.flog, "%" PRIu64 " %" PRIu64 "\n",
                                                    in.last_a, in.last_b);
                                    }
                                }
                                break;
                            }
                        } else if (mode == MODE_AES) {
                            if (sym == XK_r || sym == XK_R) {
                                aesdemo_init(&aesdemo);
                                break;
                            }
                            if (sym == XK_space) {
                                if (aesdemo.current_step + 1 < aesdemo.nsteps)
                                    aesdemo.current_step++;
                                break;
                            }
                            if (sym == XK_n || sym == XK_N) {
                                if (aesdemo.current_rk < AES_NR)
                                    aesdemo.current_rk++;
                                break;
                            }
                            if (sym == XK_p || sym == XK_P) {
                                if (aesdemo.current_rk > 0)
                                    aesdemo.current_rk--;
                                break;
                            }
                            if (sym == XK_d || sym == XK_D) {
                                uint8_t dec[16];
                                aes128_decrypt_block(&aesdemo.ctx, aesdemo.ct, dec);
                                memcpy(aesdemo.dec, dec, 16);
                                aesdemo.dec_ok = (memcmp(dec, aesdemo.pt, 16) == 0);
                                aesdemo.dec_computed = 1;
                                break;
                            }
                        }
                    } break;
                    case ClientMessage:
                        if ((Atom)e.xclient.data.l[0] == wm_delete)
                            running = 0;
                        break;
                    default:
                        break;
                } // end switch
            } // end while(XPending)
            if (mode == MODE_ELGAMAL)
                fill_ascii_elgamal(lines, rows, cols, t, &demo);
            else
                fill_ascii_aes(lines, rows, cols, &aesdemo);
            render(&a, lines, rows, cols);
            t++;
            nsleep_ms(frame_ms);
        }
}
