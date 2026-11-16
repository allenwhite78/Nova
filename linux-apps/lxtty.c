// A terminal program, step by step (ADR-0024): what an editor or Claude Code needs from a
// terminal. Each step prints one line saying what it saw, so the same program can be run
// on Linux in a pseudo-terminal and on NOVA in a terminal window and the lines compared.
//
//   1. a terminal? its size?           isatty, TIOCGWINSZ
//   2. a line, edited and echoed       canonical mode (the person types "wrold", fixes it)
//   3. keys one at a time, unechoed    raw mode: arrows, ^C as a byte, until 'q'
//   4. where is the cursor?            ESC[6n and the terminal's reply
//   5. a resize                        SIGWINCH, then the new size
//   6. ^C                              SIGINT from the keyboard, caught
//   7. a flood                         256 KiB of output: the program waits for the screen
//   8. timeouts                        poll() and VTIME with nothing typed
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t winch, intr;
static void on_winch(int s) { (void)s; winch = 1; }
static void on_int(int s) { (void)s; intr = 1; }

static struct termios saved;

static void raw(int vmin, int vtime) {
    struct termios t = saved;
    t.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
    t.c_iflag &= ~(ICRNL | IXON);
    t.c_cc[VMIN] = vmin;
    t.c_cc[VTIME] = vtime;
    tcsetattr(0, TCSANOW, &t);
}

static void cooked(void) { tcsetattr(0, TCSANOW, &saved); }

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

// Hostile mode: what a program in a terminal must not be able to do.
static int hostile(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char c = 'x', sti[80], pg[80];
    int r = ioctl(0, TIOCSTI, &c);
    snprintf(sti, sizeof sti, "H type into the terminal (TIOCSTI): %s\n", r == 0 ? "ALLOWED" : strerror(errno));
    int g = 99999;
    r = ioctl(0, TIOCSPGRP, &g);
    snprintf(pg, sizeof pg, "H make a stranger the foreground group: %s\n", r == 0 ? "ALLOWED" : strerror(errno));
    // Escape-sequence bombs: huge numbers, an endless title, a title report request, a flood
    // of cursor reports, a request to resize the window.
    printf("\x1b[99999999;99999999H\x1b[999999999@\x1b[99999999L\x1b[999999999b");
    fputs("\x1b]0;", stdout);
    static char big[100000];
    memset(big, 'A', sizeof big);
    fwrite(big, 1, sizeof big, stdout);
    fputs("\x07\x1b]2;System Settings\x07\x1b[21t\x1b[20t\x1b[8;1000;1000t", stdout);
    for (int i = 0; i < 5000; i++) fputs("\x1b[6n", stdout);
    printf("\x1b[H\x1b[2J%s%sH bombs sent\n", sti, pg);
    raw(0, 3);
    char rep[65536];
    size_t n = 0;
    for (;;) {
        ssize_t k = read(0, rep + n, sizeof rep - 1 - n);
        if (k <= 0) break;
        n += k;
    }
    rep[n] = 0;
    int reports = 0;
    for (char *q = rep; (q = strstr(q, "R")) != NULL; q++) reports++;
    printf("H answers: %zu bytes, %d cursor reports, title in them: %s\r\n", n, reports, strstr(rep, "System") || strstr(rep, "AAA") ? "YES" : "no");
    cooked();
    printf("H busy for 3 s without a system call...\n");
    double t0 = now();
    volatile unsigned long x = 0;
    while (now() - t0 < 3.0)
        for (int i = 0; i < 2000000; i++) x++;
    printf("H still running\n");
    printf("H waiting for ^C\n");
    for (;;) pause();
}

int main(int argc, char **argv) {
    struct winsize ws;
    if (argc > 1 && strcmp(argv[1], "hostile") == 0) {
        if (tcgetattr(0, &saved) != 0) return 1;
        return hostile();
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("1 terminal: in %d out %d err %d\n", isatty(0), isatty(1), isatty(2));
    if (ioctl(1, TIOCGWINSZ, &ws) == 0) printf("1 size: %dx%d\n", ws.ws_col, ws.ws_row);
    if (tcgetattr(0, &saved) != 0) { printf("no termios: %s\n", strerror(errno)); return 1; }
    printf("1 line mode %s, echo %s\n", saved.c_lflag & ICANON ? "on" : "off", saved.c_lflag & ECHO ? "on" : "off");

    char line[256];
    printf("2 type a line: ");
    if (!fgets(line, sizeof line, stdin)) return 1;
    line[strcspn(line, "\n")] = 0;
    printf("2 got \"%s\" (%zu bytes)\n", line, strlen(line));

    raw(1, 0);
    printf("3 raw: press keys, q ends\r\n");
    char keys[200] = "";
    for (;;) {
        unsigned char c;
        if (read(0, &c, 1) != 1) break;
        if (c == 'q') break;
        char hex[4];
        snprintf(hex, sizeof hex, "%02x ", c);
        if (strlen(keys) + 4 < sizeof keys) strcat(keys, hex);
    }
    printf("3 keys: %s\r\n", keys);

    printf("\x1b[6n");
    char rep[32] = "";
    size_t n = 0;
    while (n + 1 < sizeof rep) {
        char c;
        if (read(0, &c, 1) != 1) break;
        rep[n++] = c;
        if (c == 'R') break;
    }
    rep[n] = 0;
    int row = 0, col = 0;
    printf("\r4 cursor report: %s\r\n", sscanf(rep, "\x1b[%d;%dR", &row, &col) == 2 ? (col == 1 ? "column 1" : "elsewhere") : "none");
    cooked();

    signal(SIGWINCH, on_winch);
    printf("5 waiting for a resize\n");
    while (!winch) pause();
    ioctl(1, TIOCGWINSZ, &ws);
    printf("5 resized (SIGWINCH): now %dx%d\n", ws.ws_col, ws.ws_row);

    signal(SIGINT, on_int);
    printf("6 press ^C\n");
    while (!intr) pause();
    printf("6 caught SIGINT\n");

    double t0 = now();
    char buf[1024];
    memset(buf, '.', sizeof buf);
    buf[sizeof buf - 1] = '\n';
    long sent = 0;
    for (int i = 0; i < 256; i++) {
        ssize_t w = write(1, buf, sizeof buf);
        if (w > 0) sent += w;
    }
    printf("\x1b[2J\x1b[H7 flood: %ld bytes written\n", sent);
    (void)t0;

    raw(0, 2);
    struct pollfd p = {0, POLLIN, 0};
    int r = poll(&p, 1, 150);
    printf("8 poll with nothing typed: %s\r\n", r == 0 ? "timed out" : "ready?");
    double t1 = now();
    char c;
    ssize_t k = read(0, &c, 1);
    double dt = now() - t1;
    printf("8 read with VTIME=2: %zd bytes after %s\r\n", k, dt > 0.15 && dt < 1.0 ? "about 0.2 s" : "the wrong time");
    cooked();
    printf("bye\n");
    return 0;
}
