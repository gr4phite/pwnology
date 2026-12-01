#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SLOT_COUNT 16

static void *chunks[SLOT_COUNT];
static size_t sizes[SLOT_COUNT];
static int in_use[SLOT_COUNT];
unsigned long target __attribute__((aligned(16)));

static void win(void) {
    puts("TCACHE_OK");
    exit(0);
}

static int read_line(char *buf, size_t size) {
    size_t used = 0;

    while (used + 1 < size) {
        char c;
        ssize_t got = read(STDIN_FILENO, &c, 1);
        if (got == 0) {
            break;
        }
        if (got < 0) {
            return -1;
        }
        if (c == '\n') {
            break;
        }
        buf[used++] = c;
    }
    buf[used] = '\0';
    return (int)used;
}

static int read_number(unsigned long *value) {
    char line[32];
    char *end;

    if (read_line(line, sizeof(line)) <= 0) {
        return -1;
    }
    *value = strtoul(line, &end, 0);
    return *end == '\0' ? 0 : -1;
}

static int read_index(unsigned long *index) {
    return read_number(index) == 0 && *index < SLOT_COUNT ? 0 : -1;
}

static int add_chunk(void) {
    unsigned long index, size;
    void *p;

    printf("index size: ");
    if (read_index(&index) < 0 || read_number(&size) < 0 ||
        in_use[index] || size < 0x20 || size > 0x600) {
        return -1;
    }
#ifdef USE_CALLOC
    p = calloc(1, size);
#else
    p = malloc(size);
#endif
    if (p == NULL) {
        return -1;
    }
    chunks[index] = p;
    sizes[index] = size;
    in_use[index] = 1;
    puts("added");
    return 0;
}

static int free_chunk(void) {
    unsigned long index;

    printf("index: ");
    if (read_index(&index) < 0 || chunks[index] == NULL) {
        return -1;
    }
    free(chunks[index]);
    /* Deliberate bugs: pointer remains usable and double-free is allowed. */
    in_use[index] = 0;
    puts("freed");
    return 0;
}

static int edit_chunk(void) {
    unsigned long index, length;
    size_t done = 0;

    printf("index length: ");
    if (read_index(&index) < 0 || read_number(&length) < 0 ||
        chunks[index] == NULL || length > sizes[index]) {
        return -1;
    }
    puts("raw data:");
    while (done < length) {
        ssize_t got = read(STDIN_FILENO, (char *)chunks[index] + done,
                           length - done);
        if (got <= 0) {
            return -1;
        }
        done += (size_t)got;
    }
    puts("edited");
    return 0;
}

static int show_chunk(void) {
    unsigned long index;
    const unsigned char *p;
    size_t done = 0;

    printf("index: ");
    if (read_index(&index) < 0 || chunks[index] == NULL) {
        return -1;
    }
    p = chunks[index];
    puts("data:");
    while (done < 8) {
        ssize_t sent = write(STDOUT_FILENO, p + done, 8 - done);
        if (sent <= 0) {
            return -1;
        }
        done += (size_t)sent;
    }
    putchar('\n');
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    for (;;) {
        unsigned long choice;
        int result = -1;

        puts("\n1 add  2 free  3 edit  4 show  5 check  6 quit");
        printf("choice: ");
        if (read_number(&choice) < 0) {
            return 0;
        }
        switch (choice) {
        case 1: result = add_chunk(); break;
        case 2: result = free_chunk(); break;
        case 3: result = edit_chunk(); break;
        case 4: result = show_chunk(); break;
        case 5:
            if (target == 0xdeadbeef) {
                win();
            }
            puts("target was not modified");
            result = 0;
            break;
        case 6: return 0;
        }
        if (result < 0) {
            puts("error");
        }
    }
}
