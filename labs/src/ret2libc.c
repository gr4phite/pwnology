#include <stdio.h>
#include <unistd.h>

void vuln(void) {
    char buf[64];

    puts("Stage input:");
    (void)read(STDIN_FILENO, buf, 0x200);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("This binary has no win function or system import.");
    vuln();
    return 0;
}
