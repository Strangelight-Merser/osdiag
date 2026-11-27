// Real, bounded memory.high reclaim in a disposable cgroup. The target writes
// the limit itself: Linux synchronously reclaims clean cache in this thread.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static long us(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) { perror("clock_gettime"); exit(1); }
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

static void limit(long bytes)
{
    char value[32];
    int len = snprintf(value, sizeof(value), "%ld", bytes);
    int fd = open("/sys/fs/cgroup/memory.high", O_WRONLY);
    if (fd < 0 || write(fd, value, len) != len || close(fd)) {
        perror("change private cgroup memory.high"); exit(1);
    }
}

static long current(void)
{
    FILE *f = fopen("/sys/fs/cgroup/memory.current", "r");
    long bytes;
    if (!f || fscanf(f, "%ld", &bytes) != 1) { perror("memory.current"); exit(1); }
    fclose(f);
    return bytes;
}

int main(void)
{
    const long ceiling = 192L << 20, cache = 64L << 20;
    static char buf[1 << 20];
    FILE *file = tmpfile();
    if (!file) { perror("tmpfile"); return 1; }
    int fd = fileno(file);
    limit(ceiling);
    for (long offset = 0; offset < cache; offset += sizeof(buf))
        if (pwrite(fd, buf, sizeof(buf), offset) != sizeof(buf)) { perror("pwrite"); return 1; }
    if (fdatasync(fd)) { perror("fdatasync"); return 1; }
    setbuf(stdout, NULL);
    puts("ready");
    int command;
    while ((command = getchar()) != EOF) {
        long low = 0;
        if (command == 'r') {
            // Refill clean, reclaimable pages before measuring the limit write.
            if (lseek(fd, 0, SEEK_SET) < 0) { perror("lseek"); return 1; }
            for (long off = 0; off < cache; off += sizeof(buf))
                if (read(fd, buf, sizeof(buf)) != sizeof(buf)) { perror("read"); return 1; }
            low = current() - (48L << 20);
            if (low <= 0 || low >= ceiling) { fputs("unexpected memory.current\n", stderr); return 1; }
        }
        long start = us();
        while (us() - start < 100) {}
        if (command == 'r') limit(low);
        long end = us();
        if (command == 'r') limit(ceiling);
        printf("%ld %ld\n", start, end);
    }
    return 0;
}
