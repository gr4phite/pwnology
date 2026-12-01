#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void win(void) {
    puts("RET2WIN_OK");
    exit(0);
}

void vuln(void) {
    char buf[32];

    puts("Send your name:");
    (void)read(STDIN_FILENO, buf, 0x100);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
