PLAINTEXT ?= data/ascii.txt
CC       := gcc
CFLAGS   := -O2 -std=c11 -Wall -Wextra -pedantic
CPPFLAGS := -Icrypto -Iapp -Itests
X11LIBS  := -lX11

OBJDIR := build
BINDIR := bin


SRCS_ELGAMAL    := crypto/elgamal.c
SRCS_AES        := crypto/aes.c

SRCS_ADAPTER    := app/adapter.c
SRCS_DEMO       := tests/elgamal_demo.c
SRCS_ASCII      := app/ascii_cryptography.c

SRCS_AES_DEMO   := tests/aes_demo.c


OBJS_ELGAMAL    := $(addprefix $(OBJDIR)/,$(SRCS_ELGAMAL:.c=.o))
OBJS_AES        := $(addprefix $(OBJDIR)/,$(SRCS_AES:.c=.o))

OBJS_ADAPTER    := $(addprefix $(OBJDIR)/,$(SRCS_ADAPTER:.c=.o))
OBJS_DEMO       := $(addprefix $(OBJDIR)/,$(SRCS_DEMO:.c=.o))
OBJS_ASCII      := $(addprefix $(OBJDIR)/,$(SRCS_ASCII:.c=.o))

OBJS_AES_DEMO   := $(addprefix $(OBJDIR)/,$(SRCS_AES_DEMO:.c=.o))


BIN_DEMO        := $(BINDIR)/elgamal_demo
BIN_ASCII       := $(BINDIR)/ascii_cryptography
BIN_AES_DEMO    := $(BINDIR)/aes_demo

.PHONY: all clean demo ascii aes-demo run-demo run-ascii run-aes-demo

all: demo ascii aes-demo

$(OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BINDIR):
	@mkdir -p $(BINDIR)


demo: $(BINDIR) $(OBJS_ELGAMAL) $(OBJS_ADAPTER) $(OBJS_DEMO)
	$(CC) $(CFLAGS) -o $(BIN_DEMO) $(OBJS_ELGAMAL) $(OBJS_ADAPTER) $(OBJS_DEMO)

run-demo: demo
	$(BIN_DEMO) genkeys 32 keys.txt
	$(BIN_DEMO) enc $(PLAINTEXT) ciphertext.txt keys.txt
	$(BIN_DEMO) dec ciphertext.txt roundtrip.txt keys.txt


ascii: $(BINDIR) $(OBJS_ELGAMAL) $(OBJS_AES) $(OBJS_ADAPTER) $(OBJS_ASCII)
	$(CC) $(CFLAGS) -o $(BIN_ASCII) \
	    $(OBJS_ELGAMAL) $(OBJS_AES) $(OBJS_ADAPTER) $(OBJS_ASCII) $(X11LIBS)

run-ascii: ascii
	$(BIN_ASCII)


aes-demo: $(BINDIR) $(OBJS_AES) $(OBJS_AES_DEMO)
	$(CC) $(CFLAGS) -o $(BIN_AES_DEMO) $(OBJS_AES) $(OBJS_AES_DEMO)

run-aes-demo: aes-demo
	$(BIN_AES_DEMO)


clean:
	rm -rf $(OBJDIR) $(BINDIR) \
	       ciphertext.txt roundtrip.txt keys.txt cipher_text_gui.txt

