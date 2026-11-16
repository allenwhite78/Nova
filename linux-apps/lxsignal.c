// Signals (ADR-0022 N3): handlers, masks, pending signals, SIGPIPE, an alternate stack,
// a signal to another thread interrupting its sleep, siglongjmp out of a handler, and
// finally a default action ending the program. Prints only what's the same everywhere.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t got, info_ok, on_alt;
static volatile double handler_math;
static char *alt;
static sigjmp_buf jump;

static void with_info(int sig, siginfo_t *si, void *uc) {
    got = sig;
    info_ok = si->si_signo == sig && uc != 0;
    volatile double a = 2.5, b = 4.0; // the handler uses the FPU too
    handler_math = a * b + 0.25;
}
static void plain(int sig) { got = sig; }
static void where(int sig) {
    char here;
    on_alt = &here >= alt && &here < alt + 65536;
    got = sig;
}
static void jumper(int sig) { siglongjmp(jump, sig); }

static volatile int woke_err;
static void *sleeper(void *arg) {
    struct timespec t = {5, 0};
    woke_err = nanosleep(&t, 0) == -1 ? errno : 0;
    return arg;
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    struct sigaction sa = {0};

    sa.sa_sigaction = with_info;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    volatile double x = 1.5, y = 3.25; // live in SIMD registers across the signal
    raise(SIGUSR1);
    printf("handler ran: %s, siginfo right: %s, FPU state kept: %s, handler's math: %g\n",
           got == SIGUSR1 ? "yes" : "no", info_ok ? "yes" : "no", x * y == 4.875 ? "yes" : "NO", handler_math);

    sa.sa_handler = plain;
    sa.sa_flags = 0;
    sigaction(SIGUSR2, &sa, 0);
    sigset_t set, pend;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, 0);
    got = 0;
    raise(SIGUSR2);
    sigpending(&pend);
    printf("blocked: delivered %s, pending %s\n", got ? "YES" : "no", sigismember(&pend, SIGUSR2) ? "yes" : "no");
    sigprocmask(SIG_UNBLOCK, &set, 0);
    printf("unblocked: delivered %s\n", got == SIGUSR2 ? "yes" : "no");

    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    printf("ignored signal: still running\n");

    int p[2];
    pipe(p);
    close(p[0]);
    signal(SIGPIPE, SIG_IGN);
    int r = write(p[1], "x", 1);
    printf("write to a pipe nobody reads, SIGPIPE ignored: %s\n", r < 0 ? strerror(errno) : "wrote?!");
    signal(SIGPIPE, plain);
    got = 0;
    r = write(p[1], "x", 1);
    printf("same with a handler: %s, handler got %s\n", r < 0 ? strerror(errno) : "wrote?!", got == SIGPIPE ? "SIGPIPE" : "nothing");

    alt = malloc(65536);
    stack_t ss = {.ss_sp = alt, .ss_size = 65536, .ss_flags = 0};
    sigaltstack(&ss, 0);
    sa.sa_handler = where;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    printf("handler on the alternate stack: %s\n", on_alt ? "yes" : "no");

    signal(SIGUSR2, plain);
    pthread_t t;
    pthread_create(&t, 0, sleeper, 0);
    usleep(20000);
    pthread_kill(t, SIGUSR2);
    pthread_join(t, 0);
    printf("signal to a sleeping thread: its sleep ended with %s\n", strerror(woke_err));

    signal(SIGUSR1, jumper);
    int k = sigsetjmp(jump, 1);
    if (k == 0) {
        raise(SIGUSR1);
        printf("NOT REACHED\n");
    }
    sigset_t now;
    sigprocmask(SIG_BLOCK, 0, &now);
    printf("siglongjmp out of a handler: back with %d, mask restored: %s\n", k, sigismember(&now, SIGUSR1) ? "NO" : "yes");

    printf("now SIGTERM with its default action...\n");
    signal(SIGTERM, SIG_DFL);
    raise(SIGTERM);
    printf("NOT REACHED\n");
    return 0;
}
