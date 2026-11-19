// darwood-net (ADR-0028): Darwood's fetcher. One HTTP or HTTPS request per run, as an
// ordinary Linux program using the system's OpenSSL from NOVA's signed runtime cell.
//
// The cell may reach exactly one host and port, granted by NOVA for this run, and (unless the
// owner asked for a local address) only public addresses. It never parses what it gets back:
// the raw response (status line, headers, body) goes to standard output, and the sandboxed
// darwood-engine cell reads it.
//
// Standard input (written by the kernel, still checked here):
//   METHOD\nSCHEME\nHOST\nPORT\nTARGET\nCONTENT-TYPE or -\n<body bytes, POST only>
// Argument 1: the trust store (a CA file). Output on failure: "DARWOOD-ERROR <reason>\n".
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_REQ (256 * 1024)
#define MAX_RESPONSE (6 * 1024 * 1024)
#define TIMEOUT_S 30

static char in[MAX_REQ + 1];
static char out[64 * 1024];
static char resp[MAX_RESPONSE];

static int started; // output has begun: a failure now is only the exit code

static int fail(const char *fmt, ...) {
    if (started) return 1;
    char m[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    printf("DARWOOD-ERROR %s\n", m);
    fflush(stdout);
    return 1;
}

static time_t deadline;

static int wait_fd(int fd, short ev) {
    for (;;) {
        long left = (long)(deadline - time(0));
        if (left <= 0) return -1;
        struct pollfd p = {fd, ev, 0};
        int r = poll(&p, 1, (int)(left * 1000));
        if (r > 0) return 0;
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return -1;
        return -1;
    }
}

static int put_all(const char *b, size_t n) {
    while (n) {
        ssize_t k = write(1, b, n);
        if (k <= 0) return -1;
        b += k;
        n -= k;
    }
    return 0;
}

// The next line of the input (without its newline), or NULL.
static char *line(char **p, char *end) {
    char *s = *p, *nl = memchr(s, '\n', end - s);
    if (!nl) return NULL;
    *nl = 0;
    *p = nl + 1;
    return s;
}

static int printable(const char *s, int allow_space) {
    for (; *s; s++)
        if ((unsigned char)*s < 0x21 || (unsigned char)*s > 0x7e) {
            if (!(allow_space && *s == ' ')) return 0;
        }
    return 1;
}

int main(int argc, char **argv) {
    deadline = time(0) + TIMEOUT_S;
    const char *ca = argc > 1 ? argv[1] : "/etc/ssl/certs/ca-certificates.crt";
    size_t n = 0;
    for (;;) {
        ssize_t k = read(0, in + n, MAX_REQ - n);
        if (k <= 0) break;
        n += k;
        if (n == MAX_REQ) return fail("request too large");
    }
    char *p = in, *end = in + n;
    char *method = line(&p, end), *scheme = line(&p, end), *host = line(&p, end);
    char *port = line(&p, end), *target = line(&p, end), *ctype = line(&p, end);
    if (!ctype) return fail("bad request");
    size_t blen = end - p;
    int post = !strcmp(method, "POST");
    if (!post && strcmp(method, "GET")) return fail("bad method");
    int tls = !strcmp(scheme, "https");
    if (!tls && strcmp(scheme, "http")) return fail("bad scheme");
    if (!*host || strlen(host) > 253 || !printable(host, 0)) return fail("bad host");
    if (!*target || target[0] != '/' || strlen(target) > 8192 || !printable(target, 0)) return fail("bad target");
    if (strlen(ctype) > 200 || !printable(ctype, 1)) return fail("bad content type");
    char *e;
    long portn = strtol(port, &e, 10);
    if (*e || portn < 1 || portn > 65535) return fail("bad port");
    if (!post && blen) return fail("body on GET");

    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res)) return fail("name not found");
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return fail("no socket");
    fcntl(s, F_SETFL, O_NONBLOCK);
    int r = connect(s, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (r < 0 && errno == EPERM) return fail("blocked: not granted");
    if (r < 0 && errno != EINPROGRESS) return fail("could not connect");
    if (r < 0) {
        if (wait_fd(s, POLLOUT)) return fail("timed out connecting");
        struct pollfd pf = {s, POLLOUT, 0};
        poll(&pf, 1, 0);
        int err = 0;
        socklen_t el = sizeof err;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err || (pf.revents & (POLLERR | POLLHUP))) return fail("could not connect");
    }

    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0);
        if (SSL_CTX_load_verify_locations(ctx, ca, 0) != 1) return fail("no trust store");
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, s);
        if (strspn(host, "0123456789.") != strlen(host)) SSL_set_tlsext_host_name(ssl, host); // no SNI for an address
        SSL_set1_host(ssl, host);
        for (;;) {
            int k = SSL_connect(ssl);
            if (k == 1) break;
            int er = SSL_get_error(ssl, k);
            if (er == SSL_ERROR_WANT_READ && !wait_fd(s, POLLIN)) continue;
            if (er == SSL_ERROR_WANT_WRITE && !wait_fd(s, POLLOUT)) continue;
            long v = SSL_get_verify_result(ssl);
            if (v != X509_V_OK) return fail("certificate refused: %s", X509_verify_cert_error_string(v));
            return fail("secure connection failed");
        }
    }

    // The request. Everything in it was checked above.
    char hostport[300];
    if ((tls && portn == 443) || (!tls && portn == 80))
        snprintf(hostport, sizeof hostport, "%s", host);
    else
        snprintf(hostport, sizeof hostport, "%s:%ld", host, portn);
    char head[9000];
    int hl = snprintf(head, sizeof head,
                      "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Darwood/0.1 (NOVA)\r\n"
                      "Accept: text/html,application/xhtml+xml,text/plain;q=0.9,image/*;q=0.8,*/*;q=0.5\r\n"
                      "Accept-Language: en\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n",
                      method, target, hostport);
    if (post)
        hl += snprintf(head + hl, sizeof head - hl, "Content-Type: %s\r\nContent-Length: %zu\r\n",
                       strcmp(ctype, "-") ? ctype : "application/x-www-form-urlencoded", blen);
    hl += snprintf(head + hl, sizeof head - hl, "\r\n");
    if (hl >= (int)sizeof head) return fail("request too large");

    // Send the head and the body.
    const char *parts[2] = {head, p};
    size_t lens[2] = {(size_t)hl, post ? blen : 0};
    for (int i = 0; i < 2; i++) {
        size_t off = 0;
        while (off < lens[i]) {
            int k;
            if (tls) {
                k = SSL_write(ssl, parts[i] + off, lens[i] - off);
                if (k <= 0) {
                    int er = SSL_get_error(ssl, k);
                    if (er == SSL_ERROR_WANT_READ && !wait_fd(s, POLLIN)) continue;
                    if (er == SSL_ERROR_WANT_WRITE && !wait_fd(s, POLLOUT)) continue;
                    return fail("connection lost while sending");
                }
            } else {
                k = write(s, parts[i] + off, lens[i] - off);
                if (k < 0 && errno == EAGAIN) {
                    if (wait_fd(s, POLLOUT)) return fail("timed out sending");
                    continue;
                }
                if (k <= 0) return fail("connection lost while sending");
            }
            off += k;
        }
    }

    // The response, raw, until the server closes (Connection: close).
    size_t total = 0;
    for (;;) {
        int k;
        if (tls) {
            k = SSL_read(ssl, out, sizeof out);
            if (k <= 0) {
                int er = SSL_get_error(ssl, k);
                if (er == SSL_ERROR_WANT_READ) {
                    if (wait_fd(s, POLLIN)) return fail("timed out");
                    continue;
                }
                if (er == SSL_ERROR_WANT_WRITE) {
                    if (wait_fd(s, POLLOUT)) return fail("timed out");
                    continue;
                }
                break; // closed (cleanly or not: the engine checks lengths)
            }
        } else {
            k = read(s, out, sizeof out);
            if (k < 0 && errno == EAGAIN) {
                if (wait_fd(s, POLLIN)) return fail("timed out");
                continue;
            }
            if (k <= 0) break;
        }
        if (total + k > MAX_RESPONSE) return fail("page too large");
        memcpy(resp + total, out, k);
        total += k;
    }
    if (!total) return fail("empty response");
    // The whole response at once, so a failure above is never mixed into a page.
    started = 1;
    if (put_all(resp, total)) return 1;
    close(s);
    return 0;
}
