#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void win(void) {
    puts("CANARY_OK");
    exit(0);
}

void vuln(void) {
    char buf[32];

    puts("Leak stage:");
    if (fgets(buf, sizeof(buf), stdin) == NULL) {
        exit(1);
    }
    printf(buf); /* Independent format-string leak. */
    putchar('\n');

    puts("Overflow stage:");
    (void)read(STDIN_FILENO, buf, 0x100);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
