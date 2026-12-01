CC ?= gcc
CFLAGS := -O0 -g -fno-omit-frame-pointer -Wall -Wextra
BIN := bin
SRC := src

STACK_FLAGS := -no-pie -fno-stack-protector
HEAP_FLAGS := -no-pie -fstack-protector-all
TARGETS := ret2win ret2libc format canary tcache fastbin_dup srop

.PHONY: all clean check
all: $(addprefix $(BIN)/,$(TARGETS))

$(BIN):
	mkdir -p $@

$(BIN)/ret2win: $(SRC)/ret2win.c | $(BIN)
	$(CC) $(CFLAGS) $(STACK_FLAGS) -o $@ $<

$(BIN)/ret2libc: $(SRC)/ret2libc.c $(SRC)/gadgets.S | $(BIN)
	$(CC) $(CFLAGS) $(STACK_FLAGS) -o $@ $(SRC)/ret2libc.c $(SRC)/gadgets.S

$(BIN)/format: $(SRC)/format.c | $(BIN)
	$(CC) $(CFLAGS) $(STACK_FLAGS) -Wl,-z,lazy -o $@ $<

$(BIN)/canary: $(SRC)/canary.c | $(BIN)
	$(CC) $(CFLAGS) -no-pie -fstack-protector-all -o $@ $<

$(BIN)/tcache: $(SRC)/heap_menu.c | $(BIN)
	$(CC) $(CFLAGS) $(HEAP_FLAGS) -o $@ $<

$(BIN)/fastbin_dup: $(SRC)/heap_menu.c | $(BIN)
	$(CC) $(CFLAGS) $(HEAP_FLAGS) -DUSE_CALLOC -o $@ $<

$(BIN)/srop: $(SRC)/srop.S | $(BIN)
	$(CC) -g -nostdlib -static -no-pie -fno-stack-protector \
		-Wl,--build-id=none -Wl,-z,noexecstack -o $@ $<

check: all
	@for binary in $(addprefix $(BIN)/,$(TARGETS)); do \
		printf '\n== %s ==\n' "$$binary"; \
		pwn checksec "$$binary"; \
	done

clean:
	rm -rf $(BIN)
