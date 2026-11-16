/* A plain Linux C program. Nothing in it knows about NOVA: built with an ordinary Linux
   toolchain (musl or glibc, statically linked), it must print exactly the same on Linux
   and on NOVA. tools/nova.py runs it on both and compares, byte for byte. */
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static unsigned long long seed = 88172645463325252ULL;
static unsigned long long next(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static int cmp(const void *a, const void *b) { unsigned x = *(const unsigned *)a, y = *(const unsigned *)b; return (x > y) - (x < y); }

int main(int argc, char **argv) {
    printf("hello from a Linux program (%s), argc=%d\n", argc > 0 ? "argv ok" : "no argv", argc);
    printf("formatting: %d %5.2f %e %x %s %c %%\n", -42, 3.14159, 6.02e23, 0xbeef, "text", 'Z');
    printf("maths: sqrt(2)=%.12f sin(1)=%.12f pow(2,0.5)=%.12f\n", sqrt(2.0), sin(1.0), pow(2.0, 0.5));
    /* Memory: many allocations of varied sizes, written and checked. */
    enum { N = 2000 };
    char **blocks = malloc(N * sizeof *blocks);
    size_t total = 0;
    for (int i = 0; i < N; i++) {
        size_t n = 16 + next() % 5000;
        blocks[i] = malloc(n);
        memset(blocks[i], i & 0xff, n);
        total += n;
    }
    int bad = 0;
    for (int i = 0; i < N; i++) { if ((unsigned char)blocks[i][0] != (i & 0xff)) bad++; free(blocks[i]); }
    free(blocks);
    printf("memory: %d blocks, %zu bytes, %d bad\n", N, total, bad);
    /* A big block (mmap territory for most allocators). */
    size_t big = 8u << 20;
    unsigned char *m = malloc(big);
    for (size_t i = 0; i < big; i += 4096) m[i] = (unsigned char)i;
    unsigned sum = 0;
    for (size_t i = 0; i < big; i += 4096) sum += m[i];
    free(m);
    printf("big block: 8 MiB, page checksum %u\n", sum);
    /* Sorting. */
    unsigned v[1000];
    for (int i = 0; i < 1000; i++) v[i] = (unsigned)(next() % 100000);
    qsort(v, 1000, sizeof v[0], cmp);
    printf("sorted: first %u, median %u, last %u\n", v[0], v[500], v[999]);
    /* Strings and parsing. */
    char buf[128];
    snprintf(buf, sizeof buf, "%s-%04d-%.3f", "nova", 7, 2.5);
    printf("snprintf: %s, strtod: %.4f, strtol: %ld\n", buf, strtod("12.375e1", NULL), strtol("-0x1f", NULL, 16));
    /* Files: its own cell, read-only. */
    const char *dir = getenv("CELL_DIR") ? getenv("CELL_DIR") : "/cell";
    char path[256];
    snprintf(path, sizeof path, "%s/data.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) { printf("fopen failed: %s\n", strerror(errno)); return 2; }
    char line[256];
    int lines = 0;
    unsigned long chars = 0;
    while (fgets(line, sizeof line, f)) { lines++; chars += strlen(line); }
    fclose(f);
    struct stat st;
    stat(path, &st);
    printf("file: %d lines, %lu characters, stat size %lld\n", lines, chars, (long long)st.st_size);
    snprintf(path, sizeof path, "%s/does-not-exist", dir);
    f = fopen(path, "r");
    printf("missing file: %s\n", f ? "opened?!" : strerror(errno));
    f = fopen(path, "w");
    printf("writing a file: %s\n", f ? "allowed" : (errno == EROFS || errno == EACCES || errno == ENOENT) ? "refused" : strerror(errno));
    printf("done.\n");
    return 7;
}
