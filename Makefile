CC      := gcc
CFLAGS  := -fPIC -O0 -g -Wall -Ithird_party/libp11 -Iwrapper \
           -Wno-deprecated-declarations -Wno-unused-result

LIBP11_SRCS := $(filter-out \
                third_party/libp11/eng_back.c \
                third_party/libp11/eng_front.c \
                third_party/libp11/eng_parse.c \
                third_party/libp11/eng_err.c, \
                $(wildcard third_party/libp11/p11_*.c third_party/libp11/libpkcs11.c))
LIBP11_OBJS := $(LIBP11_SRCS:.c=.o)
WRAPPER_OBJS := wrapper/crypto_wrapper.o

.PHONY: all clean
all: $(LIBP11_OBJS) $(WRAPPER_OBJS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(LIBP11_OBJS) $(WRAPPER_OBJS)
