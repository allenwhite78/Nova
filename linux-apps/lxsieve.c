/* A small compute workload, unmodified Linux C: primes below 5 million. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    const unsigned n = 5000000;
    unsigned char *s = malloc(n + 1);
    memset(s, 1, n + 1);
    s[0] = s[1] = 0;
    for (unsigned i = 2; (unsigned long long)i * i <= n; i++)
        if (s[i]) for (unsigned j = i * i; j <= n; j += i) s[j] = 0;
    unsigned count = 0;
    unsigned long long sum = 0;
    for (unsigned i = 0; i <= n; i++) if (s[i]) { count++; sum += i; }
    printf("primes below %u: %u, sum %llu\n", n, count, sum);
    free(s);
    return 0;
}
