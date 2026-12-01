#include <stdio.h>
#include <stdlib.h>

unsigned long target;

void win(void) {
    puts("FORMAT_OK");
    exit(0);
}

int main(void) {
    char buf[128];

    setvbuf(stdout, NULL, _IONBF, 0);
    puts("Enter a format string:");
    if (fgets(buf, sizeof(buf), stdin) == NULL) {
        return 1;
    }

    printf(buf); /* Vulnerability: attacker controls the format string. */
    putchar('\n');

    if (target == 0x1337) {
        win();
    }

    puts("target was not modified");
    return 0;
}
