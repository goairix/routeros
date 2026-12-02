/* 仅由隔离实验的仲裁进程加载，控制单个 CLOCK_REALTIME 样本源和仲裁目录的 fsync。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* 第一次命中即留下证据，测试据此区分已注入故障和普通超时。 */
static void mark(const char *env) {
    const char *path = getenv(env);
    if (path != NULL) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) close(fd);
    }
}

int clock_gettime(clockid_t id, struct timespec *ts) {
    int rc = syscall(SYS_clock_gettime, id, ts);
    const char *path = getenv("HA_LAB_WALL");
    if (rc == 0 && id == CLOCK_REALTIME && path != NULL) {
        FILE *f = fopen(path, "r");
        if (f != NULL) {
            long long ms;
            if (fscanf(f, "%lld", &ms) == 1 && ms != 0) {
                /* 负数为相对真实墙钟的毫秒偏移，正数为精确的绝对截止时刻。 */
                if (ms < 0) ms += (long long)ts->tv_sec * 1000 + ts->tv_nsec / 1000000;
                ts->tv_sec = ms / 1000;
                ts->tv_nsec = (ms % 1000) * 1000000;
                mark("HA_LAB_CLOCK_HIT");
            }
            fclose(f);
        }
    }
    return rc;
}

int fsync(int fd) {
    const char *arm = getenv("HA_LAB_SYNC_ARM");
    const char *dir = getenv("HA_LAB_ARBITER_DIR");
    if (arm != NULL && dir != NULL && access(arm, F_OK) == 0) {
        char link[64], name[PATH_MAX];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, name, sizeof(name) - 1);
        if (n >= 0) {
            name[n] = '\0';
            if (strcmp(name, dir) == 0) {
                mark("HA_LAB_SYNC_HIT");
                errno = EIO;
                return -1;
            }
        }
    }
    return syscall(SYS_fsync, fd);
}
