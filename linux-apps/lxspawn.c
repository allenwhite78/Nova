// Processes (ADR-0022): fork + exec of a signed program with its output through a pipe and
// its exit status from waitpid; posix_spawn; fork without exec (copy on write); SIGCHLD;
// a child ended by a signal; and what may not be run. Prints only what's the same on
// every correct system. Usage: lxspawn <path of the child program>
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static volatile sig_atomic_t chld;
static void on_chld(int s) { chld += s == SIGCHLD; }

static void collect(int fd) {
    char buf[1024];
    ssize_t n, total = 0;
    while ((n = read(fd, buf + total, sizeof buf - 1 - total)) > 0) total += n;
    buf[total] = 0;
    fputs(buf, stdout);
}

static const char *res(int r) { return r < 0 ? strerror(errno) : "ALLOWED"; }

// Limits mode (NOVA only): what a program with the `processes` grant still can't run.
static int limits(void) {
    char *a[] = {"x", 0};
    int fd = open("/home/evil", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd >= 0) {
        if (write(fd, "\x7f" "ELF", 4) != 4) return 1;
        close(fd);
    }
    printf("run a file it wrote itself: %s\n", res(execve("/home/evil", a, environ)));
    printf("run a relative path: %s\n", res(execve("evil", a, environ)));
    fd = open("/tmp/evil", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd >= 0) {
        if (write(fd, "\x7f" "ELF", 4) != 4) return 1;
        close(fd);
    }
    printf("run a file it put in /tmp: %s\n", res(execve("/tmp/evil", a, environ)));
    printf("run another cell's program: %s\n", res(execve("/cell/../hello/app.elf", a, environ)));
    printf("run its manifest: %s\n", res(execve("/cell/manifest.toml", a, environ)));
    printf("run a system tool that isn't there: %s\n", res(execve("/bin/no-such-tool", a, environ)));
    printf("run a runtime library: %s\n", res(execve("/lib/x86_64-linux-gnu/libc.so.6", a, environ)));
    int made = 0, hold[2];
    if (pipe(hold)) return 1;
    for (int i = 0; i < 40; i++) {
        pid_t p = fork();
        if (p == 0) {
            // Each child runs a program that waits on a pipe nobody writes: they pile up.
            dup2(hold[0], 0);
            char *c[] = {"child", 0};
            execve("/cell/child", c, environ);
            _exit(127);
        }
        if (p < 0) break;
        made++;
    }
    printf("fork bomb: %s\n", made < 40 ? "stopped" : "ALLOWED");
    printf("still here.\n");
    return 0; // the run ends: every child with it
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "limits")) return limits();
    const char *child = argc > 1 ? argv[1] : "/cell/child";
    signal(SIGCHLD, on_chld);

    // 1. fork + exec with stdin and stdout through pipes.
    int in[2], out[2];
    if (pipe(in) || pipe(out)) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        char *args[] = {"child", "hello", "3", 0};
        char *env[] = {"NOVA_TEST=from-parent", 0};
        execve(child, args, env);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    if (write(in[1], "a line for the child\n", 21) != 21) return 1;
    close(in[1]);
    printf("1. fork+exec: child's output through a pipe:\n");
    collect(out[0]);
    close(out[0]);
    int st;
    pid_t w = waitpid(pid, &st, 0);
    printf("1. waitpid: %s, exited %d with %d\n", w == pid ? "that child" : "?", WIFEXITED(st), WEXITSTATUS(st));

    // 2. posix_spawn (glibc: clone with CLONE_VM|CLONE_VFORK).
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (pipe(out)) return 1;
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addclose(&fa, out[0]);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    char *args2[] = {"child", "spawned", "5", 0};
    int r = posix_spawn(&pid, child, &fa, 0, args2, environ);
    close(out[1]);
    printf("2. posix_spawn: %s\n", r ? strerror(r) : "started");
    collect(out[0]);
    close(out[0]);
    waitpid(pid, &st, 0);
    printf("2. it exited with %d\n", WEXITSTATUS(st));

    // 3. fork without exec: the child's writes are its own (copy on write).
    static int shared_value = 10;
    int local = 20;
    char *heap = malloc(64);
    strcpy(heap, "parent's heap");
    pid = fork();
    if (pid == 0) {
        shared_value = 11;
        local = 21;
        strcpy(heap, "child's heap");
        _exit(shared_value + local);
    }
    waitpid(pid, &st, 0);
    printf("3. fork without exec: child exited %d; parent still sees %d, %d, \"%s\"\n", WEXITSTATUS(st), shared_value, local, heap);

    // 4. SIGCHLD arrived for each child.
    printf("4. SIGCHLD received: %s\n", chld >= 3 ? "yes" : "NO");

    // 5. A child ended by a signal.
    pid = fork();
    if (pid == 0) {
        int z = open("/dev/null", O_RDONLY);
        dup2(z, 0);
        char *a[] = {"child", "crash", 0};
        execve(child, a, environ);
        _exit(127);
    }
    waitpid(pid, &st, 0);
    printf("5. a child ended by signal: signaled %d, signal %d\n", WIFSIGNALED(st), WTERMSIG(st));

    // 6. No children left.
    printf("6. waitpid with no children: %s\n", waitpid(-1, &st, WNOHANG) < 0 ? strerror(errno) : "?");
    printf("done.\n");
    return 0;
}
