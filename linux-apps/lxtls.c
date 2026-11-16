// TLS (ADR-0022 N3): an ordinary Linux client using the system's OpenSSL (libssl.so.3 from
// NOVA's signed runtime cell). Connects, verifies the server's certificate and name, and
// fetches a file over HTTPS. Prints only what's the same on every correct system.
// Usage: lxtls <address> <port> <path> <name to verify> <CA file | "system">
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static char buf[1 << 20];

static unsigned long fnv(const unsigned char *p, size_t n) {
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211UL;
    return h;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc < 6) { printf("usage: lxtls address port path name cafile|system\n"); return 2; }
    const char *addr = argv[1], *port = argv[2], *path = argv[3], *name = argv[4], *ca = argv[5];

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0);
    int ok = strcmp(ca, "system") ? SSL_CTX_load_verify_locations(ctx, ca, 0) : SSL_CTX_set_default_verify_paths(ctx);
    printf("trust store (%s): %s\n", strcmp(ca, "system") ? "the test CA only" : "the system's public roots", ok == 1 ? "loaded" : "FAILED");
    if (!strcmp(ca, "system")) {
        // Prove the system roots really are there: count them.
        X509_STORE *st = SSL_CTX_get_cert_store(ctx);
        X509_LOOKUP *lk = X509_STORE_add_lookup(st, X509_LOOKUP_file());
        int n = X509_load_cert_file(lk, "/etc/ssl/certs/ca-certificates.crt", X509_FILETYPE_PEM);
        printf("public root certificates: %s\n", n > 100 ? "more than 100" : "too few");
    }

    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(addr, port, &hints, &res)) { printf("resolve failed\n"); return 1; }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, res->ai_addr, res->ai_addrlen) < 0) { perror("connect"); return 1; }
    freeaddrinfo(res);

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, s);
    SSL_set_tlsext_host_name(ssl, name);
    SSL_set1_host(ssl, name);
    if (SSL_connect(ssl) != 1) {
        long v = SSL_get_verify_result(ssl);
        printf("handshake refused: %s\n", v != X509_V_OK ? X509_verify_cert_error_string(v) : "error");
        return 0;
    }
    printf("handshake: %s, %s, server certificate verified for %s\n", SSL_get_version(ssl), SSL_get_cipher_name(ssl), name);

    char req[512];
    snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, name);
    SSL_write(ssl, req, strlen(req));
    size_t n = 0;
    for (;;) {
        int k = SSL_read(ssl, buf + n, sizeof buf - 1 - n);
        if (k <= 0) break;
        n += k;
    }
    buf[n] = 0;
    char *body = strstr(buf, "\r\n\r\n"), *eol = strstr(buf, "\r\n");
    if (!body || !eol) { printf("no HTTP response\n"); return 1; }
    body += 4;
    size_t blen = n - (body - buf);
    printf("https: %.*s, %zu bytes, fnv %016lx\n", (int)(eol - buf), buf, blen, fnv((unsigned char *)body, blen));
    SSL_shutdown(ssl);
    close(s);
    printf("done.\n");
    return 0;
}
