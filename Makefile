CC      := gcc
CFLAGS  := -fPIC -O0 -g -Wall -Ithird_party/libp11 -Iwrapper \
           -Wno-deprecated-declarations -Wno-unused-result

# wrapper만 CodeQL DB에 들어간다. third_party/libp11/은 헤더용으로만 두고
# .c는 빌드하지 않는다. (libp11 자체 검사는 libp11-wrapper 레포 + tool2 담당)
WRAPPER_OBJS := wrapper/crypto_wrapper.o

.PHONY: all clean
all: $(WRAPPER_OBJS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(WRAPPER_OBJS)
