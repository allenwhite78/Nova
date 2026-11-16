// The child program for lxspawn: prints its arguments, an environment variable, what it
// reads from stdin, and its parent's pid relation; exits with the code it was asked for.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    printf("child: %d argument(s):", argc - 1);
    for (int i = 1; i < argc; i++) printf(" [%s]", argv[i]);
    printf("\n");
    const char *v = getenv("NOVA_TEST");
    printf("child: NOVA_TEST=%s\n", v ? v : "(unset)");
    char buf[256];
    ssize_t n = read(0, buf, sizeof buf - 1);
    if (n > 0) {
        buf[n] = 0;
        printf("child: read from stdin: %s", buf);
    }
    printf("child: my parent is %s\n", getppid() > 1 ? "a process" : "init");
    fflush(stdout);
    if (argc > 1 && !strcmp(argv[1], "crash")) {
        raise(15);
    }
    return argc > 2 ? atoi(argv[2]) : 0;
}
