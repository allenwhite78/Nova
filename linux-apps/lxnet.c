// Network sockets (ADR-0022 N2): an ordinary Linux client. Fetches a file over HTTP twice,
// once with blocking calls and once the way event-driven programs do it (non-blocking
// connect, poll). Prints only what's the same on every correct system.
// Usage: lxnet <host> <port> <path>        fetch
//        lxnet <host> <port> <path> limits print what the network policy allows
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(int r) { return r < 0 ? strerror(errno) : "ALLOWED"; }

static int resolve(const char *host, const char *port, struct sockaddr_in *out) {
    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int r = getaddrinfo(host, port, &hints, &res);
    if (r) return r;
    memcpy(out, res->ai_addr, sizeof *out);
    freeaddrinfo(res);
    return 0;
}

static unsigned long fnv(const unsigned char *p, size_t n) {
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211UL;
    return h;
}

static void report(const char *how, char *buf, size_t n) {
    char *body = strstr(buf, "\r\n\r\n");
    char *eol = strstr(buf, "\r\n");
    if (!body || !eol) { printf("%s: no HTTP response (%zu bytes)\n", how, n); return; }
    body += 4;
    size_t blen = n - (body - buf);
    printf("%s: %.*s, %zu bytes, fnv %016lx\n", how, (int)(eol - buf), buf, blen, fnv((unsigned char *)body, blen));
}

static char buf[1 << 20];

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc < 4) { printf("usage: lxnet host port path [limits]\n"); return 2; }
    const char *host = argv[1], *port = argv[2], *path = argv[3];
    char req[512];
    snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);

    if (argc > 4 && !strcmp(argv[4], "limits")) {
        struct sockaddr_in a;
        int r = resolve("api.anthropic.com", "443", &a);
        printf("look up an allowed name: %s\n", r ? gai_strerror(r) : "found");
        r = resolve("evil.example.com", "443", &a);
        printf("look up any other name: %s\n", r ? "not found" : "FOUND");
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(22)};
        sa.sin_addr.s_addr = htonl(0x0A000202); // 10.0.2.2: allowed host, other port
        printf("connect to an allowed host on another port: %s\n", err(connect(s, (void *)&sa, sizeof sa)));
        sa.sin_port = htons(443);
        sa.sin_addr.s_addr = htonl(0x01010101);
        printf("connect to an address not on the list: %s\n", err(connect(s, (void *)&sa, sizeof sa)));
        if (!resolve("api.anthropic.com", "80", &a))
            printf("connect to an allowed name on another port: %s\n", err(connect(s, (void *)&a, sizeof a)));
        close(s);
        printf("open a UDP socket (own name lookups): %s\n", err(socket(AF_INET, SOCK_DGRAM, 0)));
        printf("open an IPv6 socket: %s\n", err(socket(AF_INET6, SOCK_STREAM, 0)));
        printf("open a raw socket: %s\n", err(socket(AF_INET, SOCK_RAW, 1)));
        printf("done.\n");
        return 0;
    }

    struct sockaddr_in a;
    int r = resolve(host, port, &a);
    if (r) { printf("resolve: %s\n", gai_strerror(r)); return 1; }

    // 1. Blocking.
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, (void *)&a, sizeof a) < 0) { printf("connect: %s\n", strerror(errno)); return 1; }
    size_t sent = 0;
    while (sent < strlen(req)) {
        ssize_t k = write(s, req + sent, strlen(req) - sent);
        if (k <= 0) { printf("write: %s\n", strerror(errno)); return 1; }
        sent += k;
    }
    size_t n = 0;
    for (;;) {
        ssize_t k = read(s, buf + n, sizeof buf - 1 - n);
        if (k < 0) { printf("read: %s\n", strerror(errno)); return 1; }
        if (k == 0) break;
        n += k;
    }
    buf[n] = 0;
    close(s);
    report("blocking", buf, n);

    // 2. Non-blocking connect, poll, send, recv.
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    r = connect(s, (void *)&a, sizeof a);
    printf("non-blocking connect: %s\n", r == 0 ? "connected at once" : errno == EINPROGRESS ? "in progress" : strerror(errno));
    struct pollfd pf = {.fd = s, .events = POLLOUT};
    r = poll(&pf, 1, 10000);
    int e = -1;
    socklen_t el = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el);
    printf("poll for writable: %d ready, SO_ERROR %d\n", r, e);
    send(s, req, strlen(req), 0);
    n = 0;
    int polls = 0;
    for (;;) {
        pf.events = POLLIN;
        if (poll(&pf, 1, 10000) <= 0) { printf("poll: timed out\n"); return 1; }
        polls++;
        ssize_t k = recv(s, buf + n, sizeof buf - 1 - n, 0);
        if (k < 0 && errno == EAGAIN) continue;
        if (k <= 0) break;
        n += k;
    }
    buf[n] = 0;
    close(s);
    report("non-blocking", buf, n);
    printf("done.\n");
    return 0;
}
