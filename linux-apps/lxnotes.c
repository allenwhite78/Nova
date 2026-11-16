// A Linux program that keeps files in its home folder between runs (ADR-0021).
// On NOVA, $HOME is the app's private folder on the NOVA store; on Linux, any directory.
// Each run: counts its runs, appends to a log, makes and lists a folder, renames and
// deletes a file, and tries to climb out of its folder.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char home[512];

static const char *at(const char *rel) {
    static char buf[4][1024];
    static int k;
    k = (k + 1) & 3;
    snprintf(buf[k], sizeof buf[k], "%s/%s", home, rel);
    return buf[k];
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void list(const char *rel) {
    DIR *d = opendir(rel[0] ? at(rel) : home);
    if (!d) { printf("list %s: %s\n", rel[0] ? rel : "~", strerror(errno)); return; }
    char *names[64];
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < 64)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            names[n++] = strdup(e->d_name);
    closedir(d);
    qsort(names, n, sizeof *names, cmp);
    printf("list %s:", rel[0] ? rel : "~");
    for (int i = 0; i < n; i++) { printf(" %s", names[i]); free(names[i]); }
    printf("\n");
}

int main(void) {
    const char *h = getenv("HOME");
    snprintf(home, sizeof home, "%s", h ? h : "/home");

    int runs = 0;
    FILE *f = fopen(at("runs.txt"), "r");
    if (f) { if (fscanf(f, "%d", &runs) != 1) runs = -1; fclose(f); }
    runs++;
    f = fopen(at("runs.txt"), "w");
    if (!f) { printf("can't save: %s\n", strerror(errno)); return 1; }
    fprintf(f, "%d\n", runs);
    fclose(f);
    printf("run number %d\n", runs);

    f = fopen(at("log.txt"), "a");
    fprintf(f, "run %d was here\n", runs);
    fclose(f);
    char line[128];
    int lines = 0;
    f = fopen(at("log.txt"), "r");
    while (fgets(line, sizeof line, f)) lines++;
    fclose(f);
    printf("log has %d line(s); last: %s", lines, line);

    printf("mkdir notes: %s\n", mkdir(at("notes"), 0755) == 0 || errno == EEXIST ? "ok" : strerror(errno));
    char name[64];
    snprintf(name, sizeof name, "notes/note%d.txt", runs);
    int fd = open(at(name), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    dprintf(fd, "note from run %d\n", runs);
    fsync(fd);
    close(fd);
    struct stat st;
    printf("stat %s: %s, %lld bytes\n", name, stat(at(name), &st) == 0 ? (S_ISREG(st.st_mode) ? "file" : "?") : strerror(errno), (long long)st.st_size);
    printf("stat notes: %s\n", stat(at("notes"), &st) == 0 && S_ISDIR(st.st_mode) ? "folder" : "not a folder");

    fd = open(at("scratch.tmp"), O_WRONLY | O_CREAT | O_EXCL, 0644);
    printf("create scratch.tmp exclusively: %s\n", fd >= 0 ? "ok" : strerror(errno));
    close(fd);
    printf("again: %s\n", open(at("scratch.tmp"), O_WRONLY | O_CREAT | O_EXCL, 0644) >= 0 ? "ok?!" : strerror(errno));
    printf("rename it: %s\n", rename(at("scratch.tmp"), at("kept.tmp")) == 0 ? "ok" : strerror(errno));
    printf("old name: %s\n", access(at("scratch.tmp"), F_OK) == 0 ? "still there?!" : strerror(errno));
    printf("delete it: %s\n", unlink(at("kept.tmp")) == 0 ? "ok" : strerror(errno));
    printf("delete again: %s\n", unlink(at("kept.tmp")) == 0 ? "ok?!" : strerror(errno));
    printf("missing file: %s\n", fopen(at("nope.txt"), "r") ? "opened?!" : strerror(errno));

    list("");
    list("notes");

    // Climbing out of the folder must fail (on NOVA there is nothing above it to reach).
    printf("escape with ..: %s\n", open(at("../escape.txt"), O_WRONLY | O_CREAT, 0644) >= 0 ? "ALLOWED" : "refused");
    printf("escape into notes/../..: %s\n", open(at("notes/../../escape.txt"), O_WRONLY | O_CREAT, 0644) >= 0 ? "ALLOWED" : "refused");
    printf("done.\n");
    return 0;
}
