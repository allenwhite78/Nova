// The NOVA repository from inside a Linux app (ADR-0023): write some files in the home
// folder, push them as commits, read the history and a file back, and try what the app
// isn't allowed to do. /repo/push takes a request, and reading the same file answers it.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    write(fd, text, strlen(text));
    close(fd);
}

static void push(const char *what, const char *branch, const char *from, const char *message) {
    int fd = open("/repo/push", O_RDWR);
    if (fd < 0) { printf("%s: can't open /repo/push: %s\n", what, strerror(errno)); return; }
    dprintf(fd, "branch %s\nfrom %s\n\n%s\n", branch, from, message);
    char answer[256] = {0};
    int n = read(fd, answer, sizeof answer - 1);
    close(fd);
    if (n > 0 && !strncmp(answer, "ok ", 3)) printf("%s: ok (commit %.12s)\n", what, answer + 3);
    else printf("%s: %s", what, n > 0 ? answer : "no answer\n");
}

static void cat(const char *what, const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("%s: %s\n", what, strerror(errno)); return; }
    char buf[4096];
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    printf("%s:\n%s", what, buf);
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    mkdir("/home/src", 0755);
    mkdir("/home/src/lib", 0755);
    put("/home/src/hello.c", "#include <stdio.h>\nint main(void) { puts(\"hello, NOVA\"); return 0; }\n");
    put("/home/src/README.md", "# Demo\nWritten by an app inside NOVA.\n");
    put("/home/notes.txt", "not part of src/\n");
    push("first push", "claude/demo", "src", "Add hello.c and a README");

    put("/home/src/README.md", "# Demo\nWritten by an app inside NOVA.\nNow with a library.\n");
    put("/home/src/lib/util.h", "int twice(int x);\n");
    push("second push", "claude/demo", "src", "Add lib/util.h; extend the README");
    push("same again", "claude/demo", "src", "No changes");

    // What the app may not do.
    push("push to main", "main", "src", "Sneak onto main");
    push("push outside its branches", "claude/../main", "src", "Climb out of claude/");
    push("push a folder outside home", "claude/demo", "../linux:other", "Someone else's files");

    // Reading it back.
    int fd = open("/repo/log/claude/demo", O_RDONLY);
    char buf[2048];
    int n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
    close(fd);
    int lines = 0;
    for (int i = 0; i < n; i++) lines += buf[i] == '\n';
    printf("history of claude/demo: %d commits\n", lines);
    cat("README.md as committed", "/repo/show/claude/demo:README.md");
    printf("done.\n");
    return 0;
}
