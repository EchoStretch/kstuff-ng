#include "backpork.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <ps5/klog.h>

#include "backpork_shellcore.h"

#define IOVEC_ENTRY(x) {x ? (char *)x : 0, x ? strlen(x) + 1 : 0}
#define IOVEC_SIZE(x) (sizeof(x) / sizeof(struct iovec))
#define BACKPORK_MAX_ACTIVE_MOUNTS 4
#define BACKPORK_TRACKED_PID_COUNT 64

typedef struct backpork_app_info {
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
} backpork_app_info_t;

extern int sceKernelGetAppInfo(pid_t pid, backpork_app_info_t *info);

static pthread_mutex_t g_backpork_start_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_backpork_ready_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_backpork_ready_cond = PTHREAD_COND_INITIALIZER;
static pthread_t g_backpork_thread;
static int g_backpork_started;
static int g_backpork_ready;
static int g_backpork_ready_result;
static pthread_mutex_t g_backpork_mount_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct {
    char title_id[14];
    char *mount_path;
} g_backpork_mounts[BACKPORK_MAX_ACTIVE_MOUNTS];
static struct {
    pid_t pid;
    char title_id[14];
} g_backpork_tracked_pids[BACKPORK_TRACKED_PID_COUNT];

static void backpork_set_ready(int result)
{
    pthread_mutex_lock(&g_backpork_ready_mutex);
    if(!g_backpork_ready)
    {
        g_backpork_ready = 1;
        g_backpork_ready_result = result;
        pthread_cond_broadcast(&g_backpork_ready_cond);
    }
    pthread_mutex_unlock(&g_backpork_ready_mutex);
}

static pid_t backpork_find_pid(const char *name)
{
    int mib[4] = {1, 14, 8, 0};
    const pid_t mypid = getpid();
    pid_t pid = -1;
    size_t buf_size = 0;
    uint8_t *buf;

    if(sysctl(mib, 4, 0, &buf_size, 0, 0))
        return -1;
    buf = malloc(buf_size);
    if(!buf)
        return -1;
    if(sysctl(mib, 4, buf, &buf_size, 0, 0))
    {
        free(buf);
        return -1;
    }

    for(uint8_t *ptr = buf; ptr < buf + buf_size;)
    {
        const int ki_structsize = *(int *)ptr;
        const pid_t ki_pid = *(pid_t *)&ptr[72];
        const char *ki_tdname = (const char *)&ptr[447];
        if(ki_structsize <= 0)
            break;
        ptr += ki_structsize;
        if(!strcmp(name, ki_tdname) && ki_pid != mypid)
            pid = ki_pid;
    }

    free(buf);
    return pid;
}

static int backpork_mount2(const char *source, const char *target,
                            const char *type)
{
    struct iovec iov[] = {
        IOVEC_ENTRY("fstype"),
        IOVEC_ENTRY(type),
        IOVEC_ENTRY("from"),
        IOVEC_ENTRY(source),
        IOVEC_ENTRY("fspath"),
        IOVEC_ENTRY(target),
    };
    return nmount(iov, IOVEC_SIZE(iov), 0);
}

static int backpork_highest_sandbox_number(const char *title_id)
{
    char path[PATH_MAX];
    int highest = -1;

    for(int i = 0; i < 1000; ++i)
    {
        snprintf(path, sizeof(path), "/mnt/sandbox/%s_%03d", title_id, i);
        struct stat st;
        if(stat(path, &st) == 0 && S_ISDIR(st.st_mode))
            highest = i;
        else
            break;
    }
    return highest;
}

static char *backpork_random_folder(const char *title_id, int sandbox_num)
{
    char base[PATH_MAX];
    snprintf(base, sizeof(base), "/mnt/sandbox/%s_%03d",
             title_id, sandbox_num);

    DIR *dir = opendir(base);
    if(!dir)
        return NULL;

    struct dirent *entry;
    while((entry = readdir(dir)) != NULL)
    {
        if(entry->d_name[0] == '.')
            continue;

        char common_lib[PATH_MAX];
        snprintf(common_lib, sizeof(common_lib), "%s/%s/common/lib",
                 base, entry->d_name);
        struct stat st;
        if(stat(common_lib, &st) == 0 && S_ISDIR(st.st_mode))
        {
            char *result = strdup(entry->d_name);
            closedir(dir);
            return result;
        }
    }

    closedir(dir);
    return NULL;
}

static char *backpork_mount_fakelib(const char *sandbox_id,
                                     const char *source,
                                     const char *random_folder)
{
    struct stat st;
    if(stat(source, &st) != 0 || !S_ISDIR(st.st_mode))
        return NULL;

    char *target = malloc(PATH_MAX + 1);
    if(!target)
        return NULL;
    snprintf(target, PATH_MAX + 1, "/mnt/sandbox/%s/%s/common/lib",
             sandbox_id, random_folder);

    if(backpork_mount2(source, target, "unionfs") != 0)
    {
        const int saved_errno = errno;
        free(target);
        errno = saved_errno;
        return NULL;
    }

    klog_printf("kstuff-ng: backpork: mounted %s over %s\n", source, target);
    return target;
}

static void backpork_cleanup(char *mount_path)
{
    if(unmount(mount_path, 0) != 0 && errno != ENOENT)
        klog_printf("kstuff-ng: backpork: unmount failed for %s: %s\n",
                    mount_path, strerror(errno));
    free(mount_path);
}

static int backpork_apply_title(const char *title_id, char **mount_path_out)
{
    const int sandbox_num = backpork_highest_sandbox_number(title_id);
    if(sandbox_num < 0)
        return ENOENT;

    char sandbox_id[32];
    snprintf(sandbox_id, sizeof(sandbox_id), "%s_%03d",
             title_id, sandbox_num);

    char fakelib2[PATH_MAX];
    char fakelib[PATH_MAX];
    snprintf(fakelib2, sizeof(fakelib2),
             "/mnt/sandbox/%s/app0/fakelib2", sandbox_id);
    snprintf(fakelib, sizeof(fakelib),
             "/mnt/sandbox/%s/app0/fakelib", sandbox_id);

    struct stat st;
    const char *source = NULL;
    const char *source_name = NULL;
    if(stat(fakelib2, &st) == 0 && S_ISDIR(st.st_mode))
    {
        source = fakelib2;
        source_name = "fakelib2";
    }
    else if(stat(fakelib, &st) == 0 && S_ISDIR(st.st_mode))
    {
        source = fakelib;
        source_name = "fakelib";
    }
    if(!source)
        return ENOENT;

    char *random_folder = backpork_random_folder(title_id, sandbox_num);
    if(!random_folder)
        return ENOENT;

    klog_printf("kstuff-ng: backpork: applying %s to %s\n",
                source_name, title_id);
    char *mount_path = backpork_mount_fakelib(sandbox_id, source,
                                               random_folder);
    free(random_folder);
    if(!mount_path)
        return errno ? errno : EIO;
    *mount_path_out = mount_path;
    return 0;
}

int backpork_mount_title(const char *title_id)
{
    if(!title_id || strnlen(title_id, 14) >= 14 ||
       (strncmp(title_id, "PPSA", 4) != 0 &&
        strncmp(title_id, "CUSA", 4) != 0))
        return EINVAL;

    pthread_mutex_lock(&g_backpork_mount_mutex);
    int free_slot = -1;
    for(int i = 0; i < BACKPORK_MAX_ACTIVE_MOUNTS; ++i)
    {
        if(g_backpork_mounts[i].mount_path &&
           strcmp(g_backpork_mounts[i].title_id, title_id) == 0)
        {
            pthread_mutex_unlock(&g_backpork_mount_mutex);
            return 0;
        }
        if(!g_backpork_mounts[i].mount_path && free_slot < 0)
            free_slot = i;
    }
    if(free_slot < 0)
    {
        pthread_mutex_unlock(&g_backpork_mount_mutex);
        return EBUSY;
    }

    char *mount_path = NULL;
    int result = backpork_apply_title(title_id, &mount_path);
    if(result == 0)
    {
        snprintf(g_backpork_mounts[free_slot].title_id,
                 sizeof(g_backpork_mounts[free_slot].title_id), "%s",
                 title_id);
        g_backpork_mounts[free_slot].mount_path = mount_path;
    }
    pthread_mutex_unlock(&g_backpork_mount_mutex);
    return result;
}

static int backpork_mount_title_retry(const char *title_id, int max_attempts)
{
    int result = ENOENT;
    const struct timespec pause = {0, 1000000};
    for(int attempt = 0; attempt < max_attempts; ++attempt)
    {
        result = backpork_mount_title(title_id);
        if(result != ENOENT)
            return result;
        if(attempt + 1 < max_attempts)
            nanosleep(&pause, NULL);
    }
    return result;
}

void backpork_unmount_title(const char *title_id)
{
    if(!title_id)
        return;
    pthread_mutex_lock(&g_backpork_mount_mutex);
    for(int i = 0; i < BACKPORK_MAX_ACTIVE_MOUNTS; ++i)
    {
        if(g_backpork_mounts[i].mount_path &&
           strcmp(g_backpork_mounts[i].title_id, title_id) == 0)
        {
            char *mount_path = g_backpork_mounts[i].mount_path;
            g_backpork_mounts[i].mount_path = NULL;
            g_backpork_mounts[i].title_id[0] = '\0';
            backpork_cleanup(mount_path);
            break;
        }
    }
    pthread_mutex_unlock(&g_backpork_mount_mutex);
}

static int backpork_is_game_title(const char *title_id)
{
    return title_id &&
           (strncmp(title_id, "PPSA", 4) == 0 ||
            strncmp(title_id, "CUSA", 4) == 0);
}

static void backpork_track_pid(pid_t pid, const char *title_id)
{
    if(pid <= 0 || !backpork_is_game_title(title_id))
        return;

    int free_slot = -1;
    for(int i = 0; i < BACKPORK_TRACKED_PID_COUNT; ++i)
    {
        if(g_backpork_tracked_pids[i].pid == pid)
        {
            snprintf(g_backpork_tracked_pids[i].title_id,
                     sizeof(g_backpork_tracked_pids[i].title_id), "%s",
                     title_id);
            return;
        }
        if(g_backpork_tracked_pids[i].pid == 0 && free_slot < 0)
            free_slot = i;
    }
    if(free_slot < 0)
    {
        klog_printf("kstuff-ng: backpork: PID tracking table full for %s pid=%d\n",
                    title_id, pid);
        return;
    }
    g_backpork_tracked_pids[free_slot].pid = pid;
    snprintf(g_backpork_tracked_pids[free_slot].title_id,
             sizeof(g_backpork_tracked_pids[free_slot].title_id), "%s",
             title_id);
}

static void backpork_release_pid(pid_t pid)
{
    for(int i = 0; i < BACKPORK_TRACKED_PID_COUNT; ++i)
    {
        if(g_backpork_tracked_pids[i].pid == pid)
        {
            char title_id[sizeof(g_backpork_tracked_pids[i].title_id)];
            memcpy(title_id, g_backpork_tracked_pids[i].title_id,
                   sizeof(title_id));
            g_backpork_tracked_pids[i].pid = 0;
            g_backpork_tracked_pids[i].title_id[0] = '\0';
            backpork_unmount_title(title_id);
            return;
        }
    }
}

static int backpork_read_app_info(pid_t pid, backpork_app_info_t *appinfo,
                                  int *last_result, int *attempts)
{
    int result = -1;
    for(int attempt = 0; attempt < 6; ++attempt)
    {
        memset(appinfo, 0, sizeof(*appinfo));
        result = sceKernelGetAppInfo(pid, appinfo);
        if(result == 0 && appinfo->title_id[0] != '\0')
        {
            if(last_result)
                *last_result = result;
            if(attempts)
                *attempts = attempt + 1;
            return 0;
        }

        if(attempt < 5)
            usleep(50 * 1000);
    }

    if(last_result)
        *last_result = result;
    if(attempts)
        *attempts = 6;
    return result ? result : -1;
}

static int backpork_read_child_app_info(pid_t pid,
                                        backpork_app_info_t *appinfo,
                                        int *last_result, int *attempts)
{
    int result = -1;
    const struct timespec pause = {0, 1000000};
    for(int attempt = 0; attempt < 20; ++attempt)
    {
        memset(appinfo, 0, sizeof(*appinfo));
        result = sceKernelGetAppInfo(pid, appinfo);
        if(result == 0 && appinfo->title_id[0] != '\0')
        {
            if(last_result)
                *last_result = result;
            if(attempts)
                *attempts = attempt + 1;
            return 0;
        }

        if(attempt + 1 < 20)
            nanosleep(&pause, NULL);
    }

    if(last_result)
        *last_result = result;
    if(attempts)
        *attempts = 20;
    return result ? result : -1;
}

static void *backpork_monitor_main(void *arg)
{
    (void)arg;

    pid_t syscore_pid = -1;
    int kq = -1;
    int startup_failures = 0;
    for(;;)
    {
        if(kq < 0)
        {
            syscore_pid = backpork_find_pid("SceSysCore.elf");
            if(syscore_pid < 0)
            {
                if(++startup_failures >= 10)
                    backpork_set_ready(-1);
                sleep(1);
                continue;
            }

            kq = kqueue();
            if(kq < 0)
            {
                if(++startup_failures >= 10)
                    backpork_set_ready(-1);
                sleep(1);
                continue;
            }

            struct kevent change;
            EV_SET(&change, syscore_pid, EVFILT_PROC,
                   EV_ADD | EV_ENABLE | EV_CLEAR,
                   NOTE_FORK | NOTE_EXEC | NOTE_TRACK | NOTE_EXIT,
                   0, NULL);
            if(kevent(kq, &change, 1, NULL, 0, NULL) < 0)
            {
                close(kq);
                kq = -1;
                if(++startup_failures >= 10)
                    backpork_set_ready(-1);
                sleep(1);
                continue;
            }
            klog_printf("kstuff-ng: backpork: watching SceSysCore pid=%d\n",
                        syscore_pid);
            klog_printf("kstuff-ng: backpork: watcher registration result=0 pid=%d\n",
                        syscore_pid);
            startup_failures = 0;
            backpork_set_ready(0);
        }

        struct kevent event;
        struct timespec timeout = {1, 0};
        const int result = kevent(kq, NULL, 0, &event, 1, &timeout);
        if(result < 0)
        {
            if(errno == EINTR)
                continue;
            close(kq);
            kq = -1;
            continue;
        }
        if(result == 0)
            continue;

        if(event.fflags & (NOTE_FORK | NOTE_CHILD | NOTE_EXEC | NOTE_TRACKERR))
            klog_printf("kstuff-ng: backpork: proc event pid=%d fflags=0x%08x data=%ld\n",
                        (pid_t)event.ident, event.fflags, (long)event.data);

        if(event.flags & EV_ERROR || event.fflags & NOTE_TRACKERR ||
           ((event.fflags & NOTE_EXIT) && event.ident == syscore_pid))
        {
            close(kq);
            kq = -1;
            continue;
        }

        if(event.fflags & NOTE_CHILD)
        {
            const pid_t child_pid = (pid_t)event.ident;
            backpork_app_info_t child_info = {0};
            int child_info_result = -1;
            int child_info_attempts = 0;
            const int child_info_ready =
                backpork_read_child_app_info(child_pid, &child_info,
                                             &child_info_result,
                                             &child_info_attempts) == 0;
            if(child_info_result == 0 && child_info.title_id[0] != '\0')
            {
                char child_title_id[14] = {0};
                memcpy(child_title_id, child_info.title_id,
                       sizeof(child_title_id) - 1);
                klog_printf("kstuff-ng: backpork: child pid=%d title=%s appinfo_attempts=%d\n",
                            child_pid, child_title_id, child_info_attempts);
                if(backpork_is_game_title(child_title_id))
                {
                    backpork_track_pid(child_pid, child_title_id);
                    backpork_shellcore_clear_pending_title(child_title_id);
                    int mount_result =
                        backpork_mount_title_retry(child_title_id, 50);
                    if(mount_result != 0)
                        klog_printf("kstuff-ng: backpork: before-exec mount unavailable for %s pid=%d status=%d\n",
                                    child_title_id, child_pid, mount_result);
                }
            }
            else if(!child_info_ready)
            {
                char pending_title_id[14] = {0};
                if(backpork_shellcore_pending_title(
                       pending_title_id, sizeof(pending_title_id)) &&
                   backpork_is_game_title(pending_title_id))
                {
                    klog_printf("kstuff-ng: backpork: child pid=%d associated with pending title=%s\n",
                                child_pid, pending_title_id);
                    backpork_track_pid(child_pid, pending_title_id);
                    backpork_shellcore_clear_pending_title(pending_title_id);
                    int mount_result =
                        backpork_mount_title_retry(pending_title_id, 50);
                    if(mount_result != 0)
                        klog_printf("kstuff-ng: backpork: before-exec mount unavailable for %s pid=%d status=%d\n",
                                    pending_title_id, child_pid, mount_result);
                }
                else
                    klog_printf("kstuff-ng: backpork: child pid=%d appinfo unavailable result=%d attempts=%d title0=0x%02x\n",
                                child_pid, child_info_result,
                                child_info_attempts,
                                (unsigned char)child_info.title_id[0]);
            }
        }

        /* NOTE_TRACK limits these events to SceSysCore's process tree. Handle
         * each child PID separately so crashes before app-info is populated
         * still release the overlay on NOTE_EXIT. */
        if(event.fflags & NOTE_EXEC)
        {
            const pid_t pid = event.ident;
            backpork_app_info_t appinfo = {0};
            int appinfo_result = 0;
            int appinfo_attempts = 0;
            if(backpork_read_app_info(pid, &appinfo, &appinfo_result,
                                      &appinfo_attempts) == 0)
            {
                char title_id[14] = {0};
                memcpy(title_id, appinfo.title_id, sizeof(title_id) - 1);
                klog_printf("kstuff-ng: backpork: exec pid=%d title=%s appinfo_attempts=%d\n",
                            pid, title_id, appinfo_attempts);
                if(backpork_is_game_title(title_id))
                {
                    int mount_result =
                        backpork_mount_title_retry(title_id, 20);
                    if(mount_result != 0)
                        klog_printf("kstuff-ng: backpork: mount unavailable for %s pid=%d status=%d\n",
                                    title_id, pid, mount_result);
                    backpork_track_pid(pid, title_id);
                    backpork_shellcore_clear_pending_title(title_id);
                }
            }
            else
                klog_printf("kstuff-ng: backpork: appinfo unavailable pid=%d result=%d attempts=%d title0=0x%02x\n",
                            pid, appinfo_result, appinfo_attempts,
                            (unsigned char)appinfo.title_id[0]);
        }

        if(event.fflags & NOTE_EXIT)
            backpork_release_pid((pid_t)event.ident);
    }
}

void backpork_run(void)
{
    klog_printf("kstuff-ng: backpork: running watcher on main thread\n");
    (void)backpork_monitor_main(NULL);
}

int backpork_start(void)
{
    pthread_mutex_lock(&g_backpork_start_mutex);
    if(g_backpork_started)
    {
        pthread_mutex_unlock(&g_backpork_start_mutex);
        pthread_mutex_lock(&g_backpork_ready_mutex);
        while(!g_backpork_ready)
            pthread_cond_wait(&g_backpork_ready_cond,
                              &g_backpork_ready_mutex);
        int result = g_backpork_ready_result;
        pthread_mutex_unlock(&g_backpork_ready_mutex);
        return result;
    }

    if(pthread_create(&g_backpork_thread, NULL, backpork_monitor_main, NULL))
    {
        pthread_mutex_unlock(&g_backpork_start_mutex);
        return -1;
    }
    pthread_detach(g_backpork_thread);
    g_backpork_started = 1;
    pthread_mutex_unlock(&g_backpork_start_mutex);

    pthread_mutex_lock(&g_backpork_ready_mutex);
    while(!g_backpork_ready)
        pthread_cond_wait(&g_backpork_ready_cond, &g_backpork_ready_mutex);
    int result = g_backpork_ready_result;
    pthread_mutex_unlock(&g_backpork_ready_mutex);

    klog_printf("kstuff-ng: backpork: pthread watcher readiness result=%d\n",
                result);
    return result;
}
