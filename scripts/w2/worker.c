// Native serial worker for kernel acceptance. Request clocks exclude IPC.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "../../bpf/reclaim_pair.h"

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static sem_t acquire, acquired;
static void pause_ns(long ns)
{
    struct timespec t = {.tv_nsec = ns};
    while (nanosleep(&t, &t) && errno == EINTR) {}
}
static void *holder(void *unused)
{
    for (;;) {
        while (sem_wait(&acquire) && errno == EINTR) {}
        pthread_mutex_lock(&lock);
        sem_post(&acquired);
        pause_ns(8000000);
        pthread_mutex_unlock(&lock);
    }
}
static long us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

int main(int argc, char **argv)
{
    __u64 slot = 0;
    if (reclaim_begin(&slot, 5) || reclaim_end(&slot) != 5 ||
        reclaim_end(&slot) || reclaim_begin(&slot, 10) ||
        !reclaim_begin(&slot, 20) || reclaim_end(&slot) != 20 || reclaim_end(&slot))
        return 1;
    setbuf(stdout, NULL);
    pthread_t thread;
    if (sem_init(&acquire, 0, 0) || sem_init(&acquired, 0, 0)) return 1;
    if (pthread_create(&thread, NULL, holder, NULL)) return 1;
    const size_t size = 128UL << 20;
    volatile unsigned char *pages = NULL;
    FILE *file = NULL;
    if (argc == 2 && !strcmp(argv[1], "reclaim")) {
        file = tmpfile();
        if (!file || ftruncate(fileno(file), size)) return 1;
        pages = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, fileno(file), 0);
        if (pages == MAP_FAILED) return 1;
        for (size_t offset = 0; offset < size; offset += 4UL << 20) {
            for (size_t i = 0; i < (4UL << 20); i += 4096) pages[offset+i] = 1;
            if (msync((void *)(pages+offset), 4UL << 20, MS_SYNC)) return 1;
        }
    }
    puts("ready");
    int cmd, word = 0;
    size_t offset = 0;
    while ((cmd = getchar()) != EOF) {
        if (cmd == 'f') {
            sem_post(&acquire);
            while (sem_trywait(&acquired)) {
                if (errno != EAGAIN) return 1;
                sched_yield();
            }
        }
        long start = us();
        // Common nonzero fast path for measured baseline and every request.
        while (us() - start < 100) {}
        switch (cmd) {
        case 'f': pthread_mutex_lock(&lock); pthread_mutex_unlock(&lock); break;
        case 's': pause_ns(8000000); break;
        case 'n':
            if (syscall(SYS_futex,&word,FUTEX_WAIT_PRIVATE,1,NULL,NULL,0) != -1 || errno != EAGAIN) return 1;
            if (syscall(SYS_futex,&word,FUTEX_WAKE_PRIVATE,1,NULL,NULL,0) < 0) return 1;
            break;
        case 'r':
            for (size_t i=0; i<(4UL<<20); i+=4096) (void)pages[offset+i];
            offset=(offset+(4UL<<20))%size;
            break;
        }
        printf("%ld %ld\n", start, us());
    }
    return 0;
}
