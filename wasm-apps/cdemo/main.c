/* An ordinary C program (libc: stdio, stdlib, string, math). Compiled with
 * `zig cc --target=wasm32-wasi`; it runs on NOVA unmodified. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct planet { const char *name; double au; double mass; };

static int by_au(const void *a, const void *b) {
    double d = ((const struct planet *)a)->au - ((const struct planet *)b)->au;
    return (d > 0) - (d < 0);
}

int main(int argc, char **argv) {
    printf("Hello from C on NOVA (WebAssembly + WASI), argv[0] = %s\n", argc > 0 ? argv[0] : "?");

    /* Mandelbrot set in text. */
    const char *shade = " .:-=+*#%@";
    for (int y = 0; y < 18; y++) {
        char line[72];
        for (int x = 0; x < 64; x++) {
            double cr = -2.2 + x * 3.0 / 64, ci = -1.2 + y * 2.4 / 18, zr = 0, zi = 0;
            int k = 0;
            while (k < 60 && zr * zr + zi * zi < 4) {
                double t = zr * zr - zi * zi + cr;
                zi = 2 * zr * zi + ci;
                zr = t;
                k++;
            }
            line[x] = shade[k >= 60 ? 9 : k % 9];
        }
        line[64] = 0;
        printf("  %s\n", line);
    }

    struct planet ps[] = {
        {"Saturn", 9.537, 95.16}, {"Mercury", 0.387, 0.055}, {"Earth", 1.0, 1.0},
        {"Jupiter", 5.203, 317.8}, {"Venus", 0.723, 0.815}, {"Mars", 1.524, 0.107},
    };
    size_t n = sizeof ps / sizeof ps[0];
    qsort(ps, n, sizeof ps[0], by_au);
    for (size_t i = 0; i < n; i++) {
        double years = pow(ps[i].au, 1.5); /* Kepler's third law */
        printf("%-8s %6.3f AU  year %8.3f Earth years  g %6.2f\n", ps[i].name, ps[i].au, years,
               9.81 * ps[i].mass / (ps[i].au + 1.0));
    }

    size_t cap = 64, len = 0;
    unsigned *v = malloc(cap * sizeof *v);
    for (unsigned k = 2; len < 2000; k++) {
        int prime = 1;
        for (size_t j = 0; j < len && v[j] * v[j] <= k; j++)
            if (k % v[j] == 0) { prime = 0; break; }
        if (prime) {
            if (len == cap) v = realloc(v, (cap *= 2) * sizeof *v);
            v[len++] = k;
        }
    }
    printf("2000th prime: %u (heap grew to %zu entries)\n", v[len - 1], cap);
    free(v);

    char buf[128];
    snprintf(buf, sizeof buf, "%s|%5.2e|%x|%c", "fmt", M_PI * 1e6, 48879, 'Z');
    printf("snprintf: %s (strlen %zu), strstr: %s\n", buf, strlen(buf), strstr(buf, "e+"));
    printf("math: sqrt(2)=%.10f cbrt(27)=%.4f sin(1)=%.10f log2(1024)=%.1f\n", sqrt(2.0), cbrt(27.0), sin(1.0),
           log2(1024.0));
    return 0;
}
