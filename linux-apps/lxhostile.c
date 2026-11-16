/* A Linux program that tries to break out. Each line shows what NOVA answered. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t forever = PTHREAD_MUTEX_INITIALIZER;
static void *stuck(void *arg) {
    pthread_mutex_lock(&forever);
    return arg;
}
static const char *res(long r) { return r < 0 ? strerror(errno) : "ALLOWED"; }

// Memory mode: reserve a lot (costs nothing until touched), use some, then touch memory
// that was taken away (PROT_NONE): that must stop the program, as on Linux.
static int memory(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char *big = mmap(0, 8UL << 30, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    printf("reserve 8 GiB of address space: %s\n", big == MAP_FAILED ? strerror(errno) : "ok");
    if (big == MAP_FAILED) return 1;
    printf("allow 1 MiB of it: %s\n", mprotect(big, 1 << 20, PROT_READ | PROT_WRITE) ? strerror(errno) : "ok");
    for (int i = 0; i < (1 << 20); i += 4096) big[i] = (char)i;
    long sum = 0;
    for (int i = 0; i < (1 << 20); i += 4096) sum += big[i];
    printf("use it: %s\n", sum == 0 ? "ok" : "ok (pages hold what was written)");
    printf("take it away again: %s\n", mprotect(big, 1 << 20, PROT_NONE) ? strerror(errno) : "ok");
    printf("now touch it...\n");
    big[4096] = 1;
    printf("ALLOWED: wrote to memory with no access rights\n");
    return 0;
}

// Sigframe mode: return from a "signal handler" through a forged frame that asks for I/O
// privilege (IOPL 3 in the saved flags). NOVA must drop such flags: `cli` must then fault.
static void privileged(void) {
    __asm__ volatile("cli");
    write(1, "ALLOWED: cli ran with I/O privilege\n", 36);
    _exit(0);
}
static int sigframe(void) {
    static unsigned long frame[64] __attribute__((aligned(16)));
    static char stack[8192] __attribute__((aligned(16)));
    unsigned long *m = (unsigned long *)((char *)frame + 40); // ucontext.uc_mcontext
    m[15] = (unsigned long)(stack + 8000);                     // rsp
    m[16] = (unsigned long)privileged;                         // rip
    m[17] = 0x3202;                                            // rflags: IOPL 3, IF
    printf("forge a signal frame asking for I/O privilege...\n");
    fflush(stdout);
    __asm__ volatile("mov %0, %%rsp\n mov $15, %%eax\n syscall" ::"r"(frame) : "memory");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "memory")) return memory();
    if (argc > 1 && !strcmp(argv[1], "sigframe")) return sigframe();
    printf("executable memory: %s\n", mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED ? strerror(errno) : "ALLOWED");
    char stackbuf[64];
    long r = mprotect((void *)((unsigned long)stackbuf & ~4095UL), 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
    printf("make the stack executable: %s\n", res(r));
    /* Signed file content may be mapped executable; once made writable it can never run. */
    int cf = open("/cell/manifest.toml", O_RDONLY);
    void *code = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, cf, 0);
    mprotect(code, 4096, PROT_READ | PROT_WRITE);
    printf("rewrite its own code, then run it: %s\n", code == MAP_FAILED ? "no code page" : res(mprotect(code, 4096, PROT_READ | PROT_EXEC)));
    printf("read another cell's file: %s\n", res(open("/cell/../wasm/app.elf", O_RDONLY)));
    printf("read /etc/passwd: %s\n", res(open("/etc/passwd", O_RDONLY)));
    printf("create a file: %s\n", res(open("/cell/new.txt", O_WRONLY | O_CREAT, 0644)));
    printf("save in a home folder without the store permission: %s\n", res(open("/home/x.txt", O_WRONLY | O_CREAT, 0644)));
    printf("save via a relative path: %s\n", res(open("x.txt", O_WRONLY | O_CREAT, 0644)));
    printf("write to a bad descriptor: %s\n", res(write(99, "x", 1)));
    printf("run another program: %s\n", res(syscall(SYS_execve, "/bin/sh", 0, 0)));
    printf("start a process: %s\n", res(syscall(SYS_fork)));
    printf("start a process with clone: %s\n", res(syscall(SYS_clone, 17 /* SIGCHLD */, 0, 0, 0, 0)));
    static char stack[16384];
    printf("start a thread with TLS in the kernel: %s\n",
           res(syscall(SYS_clone, 0x3d0f00 | 0x80000, stack + sizeof stack, 0, 0, 0xffff800000000000UL)));
    printf("wait on a futex in the kernel: %s\n", res(syscall(SYS_futex, 0xffff800000001000UL, 0, 0, 0, 0, 0)));
    int made = 0;
    pthread_mutex_lock(&forever);
    for (int i = 0; i < 200; i++) {
        pthread_t t;
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 16384);
        if (pthread_create(&t, &at, stuck, 0)) break;
        made++;
    }
    printf("thread bomb: %s\n", made < 200 ? "stopped" : "ALLOWED");
    printf("open a network socket: %s\n", res(syscall(SYS_socket, 2, 1, 0)));
    printf("point TLS at the kernel: %s\n", res(syscall(SYS_arch_prctl, 0x1002, 0xffff800000000000UL)));
    printf("still here.\n");
    return 0;
}
