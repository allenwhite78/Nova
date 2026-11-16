// Threads (ADR-0021 L2c): an ordinary pthreads program. Prints only what is the same on
// every correct system (no thread ids or timings), so NOVA's output can be compared with
// Linux line for line. With the argument "deadlock" it deadlocks on purpose.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// 1. Split work: count primes in four ranges at once.
static void *count_primes(void *arg) {
    long lo = (long)arg * 25000, hi = lo + 25000, n = 0;
    for (long k = lo < 2 ? 2 : lo; k < hi; k++) {
        int prime = 1;
        for (long d = 2; d * d <= k; d++)
            if (k % d == 0) { prime = 0; break; }
        n += prime;
    }
    return (void *)n;
}

// 2. A shared counter behind a mutex.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;
static void *add(void *arg) {
    for (int i = 0; i < 20000; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return arg;
}

// 3. Producer and consumer with condition variables.
static pthread_mutex_t qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qcond = PTHREAD_COND_INITIALIZER;
static int queue[8], qn, done;
static long consumed_sum;
static void *consumer(void *arg) {
    for (;;) {
        pthread_mutex_lock(&qlock);
        while (qn == 0 && !done) pthread_cond_wait(&qcond, &qlock);
        if (qn == 0 && done) { pthread_mutex_unlock(&qlock); return arg; }
        consumed_sum += queue[--qn];
        pthread_cond_broadcast(&qcond);
        pthread_mutex_unlock(&qlock);
    }
}

// 4. A thread that spins (no system calls) until another sets a flag: only works if the
// system takes the CPU away from a spinning thread.
static atomic_int flag;
static void *spinner(void *arg) {
    while (!atomic_load(&flag)) { }
    return arg;
}
static void *setter(void *arg) {
    atomic_store(&flag, 1);
    return arg;
}

// 5. Thread-local storage.
static __thread int mine = 7;
static void *tls(void *arg) {
    mine = (int)(long)arg;
    usleep(1000);
    return (void *)(long)(mine == (int)(long)arg && syscall(SYS_gettid) != getpid());
}

// Deadlock on purpose: each thread holds one lock and wants the other.
static pthread_mutex_t a = PTHREAD_MUTEX_INITIALIZER, b = PTHREAD_MUTEX_INITIALIZER;
static void *ab(void *arg) {
    pthread_mutex_lock(&a);
    usleep(20000);
    pthread_mutex_lock(&b);
    return arg;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0); // a line at a time, so progress shows even if stopped
    if (argc > 1 && !strcmp(argv[1], "deadlock")) {
        pthread_t t;
        pthread_mutex_lock(&b);
        pthread_create(&t, 0, ab, 0);
        usleep(10000);
        pthread_mutex_lock(&a);
        printf("not reached\n");
        return 0;
    }

    pthread_t t[4];
    long total = 0;
    for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, count_primes, (void *)i);
    for (int i = 0; i < 4; i++) { void *r; pthread_join(t[i], &r); total += (long)r; }
    printf("primes below 100000, counted by 4 threads: %ld\n", total);

    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, add, 0);
    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
    printf("4 threads x 20000 locked increments: %ld\n", counter);

    pthread_t c[2];
    for (int i = 0; i < 2; i++) pthread_create(&c[i], 0, consumer, 0);
    long produced = 0;
    for (int v = 1; v <= 500; v++) {
        pthread_mutex_lock(&qlock);
        while (qn == 8) pthread_cond_wait(&qcond, &qlock);
        queue[qn++] = v;
        produced += v;
        pthread_cond_broadcast(&qcond);
        pthread_mutex_unlock(&qlock);
    }
    pthread_mutex_lock(&qlock);
    done = 1;
    pthread_cond_broadcast(&qcond);
    pthread_mutex_unlock(&qlock);
    for (int i = 0; i < 2; i++) pthread_join(c[i], 0);
    printf("producer/consumer: produced %ld, consumed %ld\n", produced, consumed_sum);

    pthread_create(&t[0], 0, spinner, 0);
    usleep(1000);
    pthread_create(&t[1], 0, setter, 0);
    pthread_join(t[0], 0);
    pthread_join(t[1], 0);
    printf("a spinning thread was preempted and saw the flag: yes\n");

    int ok = 1;
    for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, tls, (void *)(i + 100));
    for (int i = 0; i < 4; i++) { void *r; pthread_join(t[i], &r); ok &= (long)r == 1; }
    printf("each thread has its own thread-local variable and id: %s (main's still %d)\n", ok ? "yes" : "NO", mine);

    long t0 = now_ms();
    struct timespec half = {0, 50000000};
    nanosleep(&half, 0);
    long slept = now_ms() - t0;
    printf("nanosleep 50 ms: %s\n", slept >= 49 && slept < 1000 ? "slept" : "wrong");

    pthread_mutex_lock(&qlock);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_nsec += 30000000;
    if (until.tv_nsec >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
    int r = pthread_cond_timedwait(&qcond, &qlock, &until);
    pthread_mutex_unlock(&qlock);
    printf("timed wait with nobody signalling: %s\n", r == ETIMEDOUT ? "timed out" : strerror(r));
    printf("done.\n");
    return 0;
}
