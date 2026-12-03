#include <stdio.h>
#include <unistd.h>

static const char banner[] = "pwnology-capstone-banner-7f3a";

void vuln(void) {
    char buf[64];

    puts("Input:");
    (void)read(STDIN_FILENO, buf, 0x200);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("banner: %p\n", (void *)banner);
    printf("puts: %p\n", (void *)puts);
    vuln();
    return 0;
}
