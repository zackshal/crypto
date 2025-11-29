PLAINTEXT ?= data/ascii.txt
CC       := gcc
CFLAGS   := -O2 -std=c11 -Wall -Wextra -pedantic
CPPFLAGS := -Icrypto -Iapp -Itests
X11LIBS  := -lX11

OBJDIR := build
BINDIR := bin

SRCS_ELGAMAL := crypto/elgamal.c
SRCS_ADAPTER := app/adapter.c
SRCS_DEMO    := tests/elgamal_demo.c
SRCS_ASCII   := app/ascii_cryptography.c

OBJS_ELGAMAL := $(addprefix $(OBJDIR)/,$(SRCS_ELGAMAL:.c=.o))
OBJS_ADAPTER := $(addprefix $(OBJDIR)/,$(SRCS_ADAPTER:.c=.o))
OBJS_DEMO    := $(addprefix $(OBJDIR)/,$(SRCS_DEMO:.c=.o))
OBJS_ASCII   := $(addprefix $(OBJDIR)/,$(SRCS_ASCII:.c=.o))

BIN_DEMO  := $(BINDIR)/elgamal_demo
BIN_ASCII := $(BINDIR)/ascii_cryptography

.PHONY: all clean demo ascii run-demo run-ascii

all: demo ascii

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

ascii: $(BINDIR) $(OBJS_ELGAMAL) $(OBJS_ADAPTER) $(OBJS_ASCII)
	$(CC) $(CFLAGS) -o $(BIN_ASCII) $(OBJS_ELGAMAL) $(OBJS_ADAPTER) $(OBJS_ASCII) $(X11LIBS)

run-ascii: ascii
	$(BIN_ASCII)

clean:
	rm -rf $(OBJDIR) $(BINDIR) ciphertext.txt roundtrip.txt keys.txt cipher_text_gui.txt
