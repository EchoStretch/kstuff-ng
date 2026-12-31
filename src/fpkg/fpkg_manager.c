#include "fpkg_manager.h"
#include "diag.h"

#include "a53_transport.h"
#include <ps5/klog.h>
#include "fpkg_patch.h"
#include "fpkg_msgbuf_backend.h"
#include "fpkg_write_backend.h"
#include "fpkg_bootstrap_common.h"
#include "fpkg_key_hook.h"
#include "libkernel_getpid.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "utils.h"
#include "krw_lock.h"
#include "../../include/fpkg-control.h"
#include "../../include/fpkg-resume.h"
#include "../../include/fpkg-firmware-profile.h"

#define SYSTEM_STATE_FLAG_NAME  "SceSystemStateMgrInfo"
#define SYSTEM_STATUS_FLAG_NAME "SceSystemStateMgrStatus"
#define EVENT_FLAG_WAITMODE_OR  2U
#define EVENT_FLAG_ALL_BITS     UINT64_MAX
#define POWER_POLL_INTERVAL_US  100000U
#define FPKG_RESUME_NONAWAKE_GRACE_US \
    ((FPKG_RESUME_TIMEOUT_US / 2U) < 5000000U ? (FPKG_RESUME_TIMEOUT_US / 2U) : 5000000U)
#define FPKG_RESUME_NONAWAKE_GRACE_POLLS \
    ((FPKG_RESUME_NONAWAKE_GRACE_US / POWER_POLL_INTERVAL_US) > 0U \
         ? (FPKG_RESUME_NONAWAKE_GRACE_US / POWER_POLL_INTERVAL_US) : 1U)
#define FPKG_GROUPED_WRITE_LIMIT 5U
#define FPKG_READY_RETRY_INTERVAL_US 50000U
#define FPKG_READY_RETRIES 40U
#define FPKG_REFUSED_READY_POLLS 10U
/* restore_fpkg_ready: the A53 patch is in place, but the kernel side refused
 * readiness, which it does while an encrypted FPKG cannot be served. */
#define FPKG_READY_REFUSED (-2)
#define FPKG_RESUME_EVENT_ENTRY_LIMIT 1024U
#define FPKG_SLEEP_SECURITY_FLAG 0x04U

enum {
    /* MAIN_ON_STANDBY runs the main SoC and real A53 (for example during
     * BG_DAILY_CHECK Connected Standby wakes) and calls forceResumeAllApps().
     * SUSPEND_ON_GOING (300) still closes FPKG readiness before S3. */
    SYSTEM_STATE_INVALID = 0U,
    SYSTEM_STATE_INITIALIZING = 10U,
    SYSTEM_STATE_SHUTDOWN_ON_GOING = 100U,
    SYSTEM_STATE_POWER_SAVING = 200U,
    SYSTEM_STATE_SUSPEND_ON_GOING = 300U,
    SYSTEM_STATE_MAIN_ON_STANDBY = 500U,
    SYSTEM_STATE_WORKING = 1000U,
};

/* Power request bits in SceSystemStateMgrStatus. The status flag can report a
 * turn-off, reboot, or standby request before the state value changes. */
#define SYSTEM_STATUS_TURN_OFF_REQUEST 0x100ULL
#define SYSTEM_STATUS_REBOOT_REQUEST 0x200ULL
#define SYSTEM_STATUS_ENTER_STANDBY_REQUEST 0x400ULL

typedef intptr_t kernel_event_flag_t;

int sceKernelOpenEventFlag(kernel_event_flag_t *event_flag, const char *name);
int sceKernelPollEventFlag(kernel_event_flag_t event_flag, uint64_t bit_pattern,
                           unsigned int wait_mode, uint64_t *result_pattern);
int sceKernelCloseEventFlag(kernel_event_flag_t event_flag);
int sceKernelCreateEventFlag(kernel_event_flag_t *flag, const char *name,
                             unsigned attr, uint64_t initial, const void *opt);
int sceKernelSetEventFlag(kernel_event_flag_t flag, uint64_t bits);
int sceKernelClearEventFlag(kernel_event_flag_t flag, uint64_t mask);

void *fpkg_kekcall_target;
extern uint64_t fpkg_kekcall(uint64_t, uint64_t, uint64_t, uint64_t,
                            uint64_t, uint64_t, uint64_t);

__asm__(".text\n"
        ".global fpkg_kekcall\n"
        "fpkg_kekcall:\n"
        "mov 8(%rsp), %rax\n"
        "jmp *fpkg_kekcall_target(%rip)\n");

static pthread_mutex_t g_fpkg_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_patch_installed;
/* Whether the last install also verified the key hook for encrypted FPKGs. */
static int g_key_hook_verified;
/* Whether this console should have that key hook. */
static int g_key_hook_supported;
static int g_fpkg_reboot_required;
static pthread_t g_power_monitor_thread;
static int g_power_monitor_started;
/* Set once the first boot install attempt resolves (and on every later wake); gates license repair. */
static int g_initial_install_done;
/* Never release resident code while kernel and ShellCore hooks reference it. */
static int g_shutdown_in_progress;
static kernel_event_flag_t g_resume_gate = -1;

int fpkg_manager_shutting_down(void)
{
    return __atomic_load_n(&g_shutdown_in_progress, __ATOMIC_ACQUIRE);
}

struct fpkg_resume_mount {
    uint64_t phase3_slot;
    uint64_t phase4_slot;
    uint64_t original;
    uint64_t shadow;
    uint64_t worker_context;
    int encrypted;
};

/* A verified patch can survive a rejected PREPARE. Authorizing native sleep
 * or losing system-state visibility invalidates that proof. */
enum fpkg_patch_reuse {
    FPKG_PATCH_REUSE_NONE,
    FPKG_PATCH_REUSE_VERIFIED,
    FPKG_PATCH_REUSE_REJECTED,
};

struct power_monitor_state {
    kernel_event_flag_t event_flag;
    kernel_event_flag_t status_flag;
    int validation_required;
    int gate_closed;
    int resume_requested;
    int await_resume_request;
    uint64_t completion_bits;
    struct fpkg_resume_mount resume_mounts[KSTUFF_FPKG_RESUME_MAX_CONTEXTS];
    unsigned resume_mount_count;
    int early_resume_armed;
    int early_resume_failed;
    enum fpkg_patch_reuse patch_reuse;
    int security_flag_restore_pending;
    int no_retained_mounts;
    unsigned deferred_resume_polls;
    uint64_t resume_seen_ms; /* When ShellCore's last resume request was seen. */
    int ready_refused;
    unsigned refused_ready_polls;
    int awake_seen;
    int shutdown_from_state100;
};

static struct power_monitor_state g_power_monitor = {
    .event_flag = -1,
    .status_flag = -1,
};

static int fpkg_manager_suspend(void);

/* Both ends of an interval are read after the wake, so it does not matter
 * whether this clock runs during sleep. Zero if it cannot be read. */
static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC, &now))
        return 0;
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

/* ShellCore resumes no app at all if a resume request is not answered in time.
 * The install at load has nobody waiting for it. */
static int resume_has_time(uint32_t ms)
{
    if(g_power_monitor.resume_requested != FPKG_RESUME_REQUEST)
        return 1;
    uint64_t now = monotonic_ms(), seen = g_power_monitor.resume_seen_ms;
    return seen && now >= seen &&
           now - seen + ms <= FPKG_RESUME_TIMEOUT_US / 1000U;
}

/* With an encrypted FPKG mounted across the sleep, a missing key hook makes the
 * kernel side refuse readiness, and then no app resumes. A late finish is no
 * worse, so there is no limit. The same goes for mounts of unknown kind. */
static int key_hook_has_time(uint32_t ms)
{
    const struct power_monitor_state *monitor = &g_power_monitor;
    int encrypted = !monitor->no_retained_mounts && !monitor->resume_mount_count;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
        encrypted |= monitor->resume_mounts[i].encrypted;
    return encrypted || resume_has_time(ms);
}

/* Giving up here turns all FPKGs off, so any mounted one denies the resume. */
static int key_hook_check_has_time(uint32_t ms)
{
    return !g_power_monitor.no_retained_mounts || resume_has_time(ms);
}

static int install_stage_failed(const char *stage, int result)
{
    klog_printf("kstuff-ng: fpkg: [!] FPKG installation stage failed: %s (result=%d)\n",
           stage, result);
    return result;
}

static int resolve_fpkg_kekcall_target(void)
{
    if(!fpkg_kekcall_target)
    {
        /* getpid is an eager GLOB_DAT import and was already used by the A53
         * transport.  Reading its resolved address avoids _dynlib_dlsym,
         * whose copyin may sleep while the payload runs under the caller's
         * non-sleeping lock.  Do not inspect the stub bytes: libkernel text
         * is execute-only and a data read raises SYSTEM_XO_VIOLATION. */
        fpkg_kekcall_target = libkernel_getpid_trampoline();
        if(!fpkg_kekcall_target)
            return -1;
    }
    return 0;
}

/* On failure, errno holds the kernel side's error. */
static int publish_ready(int ready)
{
    if(resolve_fpkg_kekcall_target())
        return -1;
    uint64_t ready_flags = ready ? KSTUFF_FPKG_READY_ENABLE : 0;
    if(ready && g_key_hook_verified)
        ready_flags |= KSTUFF_FPKG_READY_KEYED;
    return fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_PATCH_READY,
                       KSTUFF_FPKG_PROTOCOL_VERSION,
                       0,
                       ready_flags,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL) == 0
         ? 0 : -1;
}

/* The retained mounts and the NO_SLEEP flag. */
static int query_fpkg_mounts(uint64_t *active)
{
    uint64_t result;

    if(!active)
        return -1;
    if(resolve_fpkg_kekcall_target())
        return -1;
    result = fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                         KSTUFF_FPKG_CONTROL_QUERY_ACTIVE,
                         KSTUFF_FPKG_PROTOCOL_VERSION,
                         0, 0,
                         KSTUFF_FPKG_CONTROL_READY_TOKEN,
                         KSTUFF_FPKG_CONTROL_KEKCALL);
    if(result == UINT64_MAX)
        return -1;
    *active = result;
    return 0;
}

static int query_retained_fpkg_count(uint64_t *count)
{
    if(query_fpkg_mounts(count))
        return -1;
    *count &= KSTUFF_FPKG_ACTIVE_COUNT_MASK;
    return 0;
}

static int read_early_kernel(uint64_t address, void *out, size_t size)
{
    if(address < UINT64_C(0xffff800000000000) ||
       address > UINT64_MAX - size || size > 64)
        return -1;
    return kernel_copyout((intptr_t)address, out, size);
}

static int read_early_u64(uint64_t address, uint64_t *out)
{
    return (address & 7) ? -1 : read_early_kernel(address, out, sizeof(*out));
}

static void clear_resume_shadow_state(struct power_monitor_state *monitor)
{
    memset(monitor->resume_mounts, 0, sizeof(monitor->resume_mounts));
    monitor->resume_mount_count = 0;
    monitor->early_resume_armed = 0;
}

enum {
    RESUME_CONTEXT_INVALID = -1,
    RESUME_CONTEXT_NATIVE,
    RESUME_CONTEXT_PLAINTEXT,
    RESUME_CONTEXT_ENCRYPTED,
};

/* Native encrypted FPKG mounts use the same callback. Only kstuff's own handle
 * pairs, plaintext or keyed, need a shadow; leave the other callback arguments
 * untouched. */
static int synthetic_resume_context(const struct fpkg_firmware_profile *profile,
                                     uint64_t context)
{
    uint64_t pfs = 0;
    uint32_t handles[2] = {0};
    if((context >> 48) != 0xffff || (context & 7) ||
       read_early_u64(context + 0x20, &pfs) || (pfs >> 48) != 0xffff ||
       profile->pfs_cmac_offset != profile->pfs_xts_offset + sizeof(handles[0]) ||
       read_early_kernel(pfs + profile->pfs_xts_offset, handles, sizeof(handles)))
        return RESUME_CONTEXT_INVALID;
    int synthetic_xts = kstuff_fpkg_xts_handle_is_synthetic(handles[0]);
    int synthetic_cmac = handles[1] == KSTUFF_FPKG_CMAC_HANDLE;
    if(synthetic_xts != synthetic_cmac)
        return RESUME_CONTEXT_INVALID;
    if(!synthetic_xts)
        return RESUME_CONTEXT_NATIVE;
    return kstuff_fpkg_keyed_entry(handles[0]) >= 0
         ? RESUME_CONTEXT_ENCRYPTED : RESUME_CONTEXT_PLAINTEXT;
}

static int collect_resume_args(const struct fpkg_firmware_profile *profile,
                                const char *phase_name, uint64_t static_callback,
                                struct power_monitor_state *monitor, int phase4)
{
    uint64_t list = 0;
    uint64_t head = (uint64_t)KERNEL_ADDRESS_DATA_BASE +
                    (profile->event_head - profile->data_base);
    uint64_t callback = (uint64_t)KERNEL_ADDRESS_TEXT_BASE +
                        (static_callback - profile->text_base);
    if(read_early_u64(head, &list))
        return -1;
    for(unsigned l = 0; list && l < 256; ++l)
    {
        uint64_t name_address, next, entry;
        char name[64] = {0};
        if(read_early_u64(list, &name_address) ||
           read_early_u64(list + 0x30, &next) ||
           read_early_u64(list + 0x40, &entry) ||
           read_early_kernel(name_address, name, sizeof(name) - 1))
            return -1;
        if(strcmp(name, phase_name))
        {
            list = next;
            continue;
        }
        for(unsigned e = 0; entry && e < FPKG_RESUME_EVENT_ENTRY_LIMIT; ++e)
        {
            /* Read the next link, callback and argument in one snapshot. */
            uint64_t record[8];
            if((entry & 7) || read_early_kernel(entry, record, sizeof(record)))
                return -1;
            if(record[6] == callback)
            {
                uint64_t arg = record[7];
                int synthetic = synthetic_resume_context(profile, arg);
                if(synthetic == RESUME_CONTEXT_INVALID)
                    return -1;
                if(synthetic != RESUME_CONTEXT_NATIVE)
                {
                    unsigned i = 0;
                    while(i < monitor->resume_mount_count &&
                          monitor->resume_mounts[i].original != arg)
                        ++i;
                    if(phase4)
                    {
                        if(i == monitor->resume_mount_count ||
                           monitor->resume_mounts[i].phase4_slot)
                            return -1;
                        monitor->resume_mounts[i].phase4_slot = entry + 0x38;
                    }
                    else
                    {
                        if(i != monitor->resume_mount_count ||
                           i == KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
                            return -1;
                        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
                        mount->phase3_slot = entry + 0x38;
                        mount->original = arg;
                        mount->encrypted = synthetic == RESUME_CONTEXT_ENCRYPTED;
                        monitor->resume_mount_count++;
                    }
                }
            }
            entry = record[0];
        }
        return entry ? -1 : 0;
    }
    return -1;
}

static uint64_t query_resume_shadow_context(unsigned index)
{
    return fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_SHADOW_CONTEXT,
                       KSTUFF_FPKG_PROTOCOL_VERSION, 0, index,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL);
}

/* A batch publication failure rolls back every candidate slot, including a
 * write which may have completed only partly. After wake, require our shadow
 * to still own each live slot before restoring its original argument. */
static int restore_resume_args(struct power_monitor_state *monitor, int rollback)
{
    int failed = 0;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        const uint64_t slots[] = {mount->phase3_slot, mount->phase4_slot};
        for(unsigned j = 0; j < 2; ++j)
        {
            uint64_t observed = 0;
            if(!slots[j])
                continue;
            if(!rollback && (read_early_u64(slots[j], &observed) ||
                             observed != mount->shadow))
            {
                failed = 1;
                continue;
            }
            if(kernel_copyin(&mount->original, (intptr_t)slots[j],
                              sizeof(mount->original)) ||
               read_early_u64(slots[j], &observed) || observed != mount->original)
                failed = 1;
        }
    }
    return failed ? -1 : 0;
}

static int arm_resume_shadow(struct power_monitor_state *monitor, uint64_t count)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    uint8_t copy[KSTUFF_FPKG_RESUME_CONTEXT_SIZE];
    uint8_t verify[KSTUFF_FPKG_RESUME_CONTEXT_SIZE];
    uint64_t observed = 0;
    int result = 1;
    if(!profile || !count || count > KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
        return result;
    result = 2;
    if(collect_resume_args(profile, "system_resume_phase3",
                           profile->phase3_callback, monitor, 0) ||
       (profile->phase4_callback &&
        collect_resume_args(profile, "system_resume_phase4",
                             profile->phase4_callback, monitor, 1)))
        goto failed;
    if(monitor->resume_mount_count != count)
    {
        klog_printf("kstuff-ng: fpkg-resume: FPKG callback/count mismatch contexts=%u pairs=%llu\n",
                   monitor->resume_mount_count, (unsigned long long)count);
        goto failed;
    }
    result = 6;
    size_t context_size = profile->pending_offset;
    if(context_size > sizeof(copy) || context_size < 0x40)
        goto failed;
    /* The control API exposes a contiguous pool. Check both ends once, also
     * rejecting a core which does not implement the requested capacity. */
    uint64_t shadow_base = query_resume_shadow_context(0);
    uint64_t shadow_size = count * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
    if(shadow_base < UINT64_C(0xffff800000000000) || (shadow_base & 7) ||
       shadow_base > UINT64_MAX - (shadow_size - 1) ||
       (count > 1 && query_resume_shadow_context((unsigned)count - 1) !=
                     shadow_base + shadow_size - KSTUFF_FPKG_RESUME_CONTEXT_SIZE))
        goto failed;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        mount->shadow = shadow_base + i * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
        if((profile->phase4_callback && !mount->phase4_slot) ||
           mount->phase3_slot == mount->phase4_slot ||
           kernel_copyout((intptr_t)mount->original, copy, context_size))
            goto failed;
        uint32_t indices[2], disabled = UINT32_MAX;
        memcpy(indices, copy + 0x38, sizeof(indices));
        if(indices[0] == UINT32_MAX || indices[1] == UINT32_MAX)
            goto failed;
        memcpy(copy + 0x38, &disabled, sizeof(disabled));
        if(kernel_copyin(copy, (intptr_t)mount->shadow, context_size) ||
           kernel_copyout((intptr_t)mount->shadow, verify, context_size) ||
           memcmp(copy, verify, context_size) ||
           read_early_u64(mount->phase3_slot, &observed) || observed != mount->original ||
           (mount->phase4_slot &&
            (read_early_u64(mount->phase4_slot, &observed) || observed != mount->original)))
            goto failed;
    }
    if(query_retained_fpkg_count(&observed) || observed != count)
        goto failed;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        if(kernel_copyin(&mount->shadow, (intptr_t)mount->phase3_slot,
                          sizeof(mount->shadow)) ||
           (mount->phase4_slot && kernel_copyin(&mount->shadow,
               (intptr_t)mount->phase4_slot, sizeof(mount->shadow))) ||
           read_early_u64(mount->phase3_slot, &observed) || observed != mount->shadow ||
           (mount->phase4_slot &&
            (read_early_u64(mount->phase4_slot, &observed) || observed != mount->shadow)))
            goto rollback;
    }
    if(query_retained_fpkg_count(&observed) || observed != count)
        goto rollback;
    monitor->early_resume_armed = 1;
    klog_printf("kstuff-ng: fpkg-resume: shadow contexts armed mounts=%u\n",
               monitor->resume_mount_count);
    return 0;

rollback:
    if(restore_resume_args(monitor, 1))
    {
        klog_printf("kstuff-ng: fpkg-resume: callback rollback failed; reboot required\n");
        return 8;
    }
    result = 7;
failed:
    clear_resume_shadow_state(monitor);
    return result;
}

static int restore_resume_contexts(struct power_monitor_state *monitor)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    if(!profile || !monitor->resume_mount_count)
        return -1;
    int failed = 0;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        uint64_t worker = 0;
        uint8_t pending = 0, suspended = 0;
        mount->worker_context = 0;
        if(read_early_u64(mount->original + profile->worker_offset, &worker) ||
           (worker >> 48) != 0xffff || (worker & 7) ||
           read_early_kernel(mount->original + profile->pending_offset, &pending, 1) ||
           read_early_kernel(worker + 0xe5, &suspended, 1) ||
           pending > 1 || pending != (suspended & 1))
            failed = 1;
        else if(pending)
            mount->worker_context = mount->original;
    }
    if(restore_resume_args(monitor, 0))
        failed = 1;
    if(failed)
    {
        for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
            monitor->resume_mounts[i].worker_context = 0;
        return -1;
    }
    monitor->early_resume_armed = 0;
    klog_printf("kstuff-ng: fpkg-resume: original callback contexts restored mounts=%u\n",
               monitor->resume_mount_count);
    return 0;
}

static int resume_original_fpkg_workers(struct power_monitor_state *monitor)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    uint64_t count = 0;
    if(!monitor->resume_mount_count)
        return 0;
    if(!profile || resolve_fpkg_kekcall_target() ||
       query_retained_fpkg_count(&count) || count != monitor->resume_mount_count)
        return -1;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        uint64_t context = mount->worker_context, worker = 0;
        uint8_t pending = 1, suspended = 1;
        if(!context)
            continue;
        if(fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_RESUME_WORKER,
                       KSTUFF_FPKG_PROTOCOL_VERSION, 0, context,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL) ||
           read_early_u64(context + profile->worker_offset, &worker) ||
           (worker >> 48) != 0xffff ||
           read_early_kernel(context + profile->pending_offset, &pending, 1) ||
           read_early_kernel(worker + 0xe5, &suspended, 1) ||
           pending || (suspended & 1))
            return -1;
        mount->worker_context = 0;
    }
    klog_printf("kstuff-ng: fpkg-resume: original FPKG I/O workers ready mounts=%u\n",
               monitor->resume_mount_count);
    clear_resume_shadow_state(monitor);
    return 0;
}

static int prepare_suspend_contexts(struct power_monitor_state *monitor)
{
    static int no_sleep_logged;
    uint64_t count = 0;
    monitor->await_resume_request = 1;
    monitor->validation_required = 1;
    if(monitor->resume_mount_count || monitor->early_resume_armed ||
       monitor->early_resume_failed || fpkg_manager_suspend())
        return -1;
    monitor->gate_closed = 1;
    if(query_fpkg_mounts(&count))
    {
        klog_printf("kstuff-ng: fpkg-resume: cannot query FPKG mounts before sleep\n");
        return -1;
    }
    if(count & KSTUFF_FPKG_ACTIVE_NO_SLEEP)
    {
        if(!no_sleep_logged)
        {
            klog_printf("kstuff-ng: fpkg-resume: [!] an encrypted FPKG failed to mount; rest mode is refused until reboot\n");
            notify("An encrypted FPKG failed to mount. Rest mode is off until you reboot.");
        }
        no_sleep_logged = 1;
        return -1;
    }
    if(!count)
        return 0;
    if(count > KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
    {
        klog_printf("kstuff-ng: fpkg-resume: too many FPKG mounts count=%llu limit=%u\n",
                   (unsigned long long)count, KSTUFF_FPKG_RESUME_MAX_CONTEXTS);
        return -1;
    }
    kstuff_krw_lock();
    int preflight = arm_resume_shadow(monitor, count);
    kstuff_krw_unlock();
    if(!preflight)
        return 0;
    if(preflight == 8)
        monitor->early_resume_failed = 1;
    klog_printf("kstuff-ng: fpkg-resume: early resume preflight failed step=%d count=%llu\n",
               preflight, (unsigned long long)count);
    return -1;
}

static int marker_present(const char *path, int *present)
{
    struct stat st;
    if(stat(path, &st) == 0)
    {
        *present = 1;
        return 0;
    }
    if(errno == ENOENT)
    {
        *present = 0;
        return 0;
    }
    return -1;
}

static int detect_console_target(enum fpkg_target_type *target)
{
    int devkit = 0;
    int testkit = 0;

    if(!target)
        return install_stage_failed("validate target output", -1);
    if(marker_present("/system/priv/lib/libSceDeci5Dtracep.sprx",
                      &devkit))
        return install_stage_failed("probe devkit marker", -1);
    /* Devkits may also expose the testkit marker. Match the core's priority. */
    if(devkit)
    {
        *target = FPKG_TARGET_DEVKIT;
        return 0;
    }
    if(marker_present("/system/priv/lib/libSceDeci5Ttyp.sprx",
                      &testkit))
        return install_stage_failed("probe testkit marker", -1);
    *target = testkit ? FPKG_TARGET_TESTKIT : FPKG_TARGET_RETAIL;
    return 0;
}

static int install_msgbuf(uint32_t firmware)
{
    enum fpkg_target_type target;
    struct fpkg_patch_transport transport;

    if(detect_console_target(&target))
        return install_stage_failed("detect MSGBUF console target", -1);
    const struct a53_transport_options options = {
        .persistent = 1,
        .batch = 1,
        .mixed_io = 0,
        .target = target,
    };
    if(!fpkg_patch_target_supported(firmware, target))
    {
        klog_printf("kstuff-ng: fpkg: [!] no MSGBUF FPKG profile for firmware 0x%08x target %s\n",
               firmware, fpkg_patch_target_name(target));
        return -1;
    }
    if(a53_transport_initialize(&options))
        return install_stage_failed("initialize MSGBUF A53 transport", -1);
    g_key_hook_supported = fpkg_has_key_hook(firmware, target);
    a53_transport_make_fpkg(&transport, 1, firmware);
    transport.quiet_mode = 1;
    if(fpkg_msgbuf_enable(&transport, firmware, target))
        return install_stage_failed("enable MSGBUF backend", -1);
    transport.has_time = key_hook_has_time;
    transport.has_time_present = key_hook_check_has_time;
    return fpkg_patch_run_target(&transport, firmware, target,
                                FPKG_PATCH_INSTALL, 1);
}

static int install_a53_write(struct fpkg_patch_transport *transport,
                             uint32_t firmware, enum fpkg_target_type target)
{
    struct timespec started, finished;

    if(fpkg_write_enable(transport, firmware, target))
        return install_stage_failed("enable A53 WRITE_MEMORY worker", -1);
    a53_transport_reset_stats();
    int timed = clock_gettime(CLOCK_MONOTONIC, &started) == 0;
    int result = fpkg_patch_run_target(transport, firmware, target,
                                      FPKG_PATCH_INSTALL, 1);
    if(timed && clock_gettime(CLOCK_MONOTONIC, &finished) == 0)
    {
        int64_t elapsed_ns =
            (int64_t)(finished.tv_sec - started.tv_sec) * 1000000000LL +
            (int64_t)(finished.tv_nsec - started.tv_nsec);
        uint64_t elapsed_us = elapsed_ns > 0 ? (uint64_t)elapsed_ns / 1000 : 0;
        uint64_t transactions = transport->transaction_count
            ? transport->transaction_count(transport->context) : 0;
        klog_printf("kstuff-ng: fpkg: A53 WRITE result=%d elapsed_us=%lu requests=%lu\n",
               result, (unsigned long)elapsed_us,
               (unsigned long)transactions);
    }
    return result;
}

static int install_sdbgp(uint32_t system_firmware)
{
    char version[160];
    struct fpkg_patch_transport transport;
    enum fpkg_target_type local_target = FPKG_TARGET_ANY;
    if(system_firmware <= 0x11400000U &&
       detect_console_target(&local_target))
        return -1;
    const int direct_write = local_target == FPKG_TARGET_RETAIL;
    const struct a53_transport_options options = {
        .persistent = 1,
        .batch = 1,
        .mixed_io = 1,
        .target = local_target,
    };

    if(a53_transport_initialize(&options))
        return install_stage_failed("initialize grouped SDBGP transport",
                                    -1);
    uint32_t firmware = system_firmware;
    enum fpkg_target_type target = local_target;
    if(!direct_write)
    {
        if(a53_transport_get_version(version, sizeof(version)))
            return install_stage_failed("read A53 firmware identity", -1);
        uint32_t a53_firmware = a53_transport_parse_release(version);
        firmware = a53_firmware ? a53_firmware : system_firmware;
        target = fpkg_patch_parse_target(version);
        if(a53_firmware && a53_firmware != system_firmware)
        {
            klog_printf("kstuff-ng: fpkg: [!] A53/system firmware mismatch: A53=0x%08x system=0x%08x\n",
                   a53_firmware, system_firmware);
            return -1;
        }
    }
    if(!fpkg_patch_target_supported(firmware, target))
    {
        klog_printf("kstuff-ng: fpkg: [!] no SDBGP FPKG profile for firmware 0x%08x target %s\n",
               firmware, fpkg_patch_target_name(target));
        return -1;
    }
    a53_transport_reset_stats();
    a53_transport_make_fpkg(&transport, 1, firmware);
    transport.quiet_mode = 1;
    if(!transport.publish_code)
        return install_stage_failed(
            "validate cross-core SDBGP publication layout", -1);
    if(firmware <= 0x11400000U)
        return install_a53_write(&transport, firmware, target);
    if(a53_transport_enable_grouped_fpkg(
            &transport, FPKG_GROUPED_WRITE_LIMIT))
        return install_stage_failed("enable grouped FPKG transport", -1);
    return fpkg_patch_run_target(&transport, firmware, target,
                                FPKG_PATCH_INSTALL, 1);
}

static int install_patch(void)
{
    uint32_t firmware = kernel_get_fw_version() & 0xffff0000U;

    if(!fpkg_patch_firmware_supported(firmware))
    {
        klog_printf("kstuff-ng: fpkg: [!] FPKG patch does not support system firmware 0x%08x\n",
               firmware);
        return -1;
    }
    if(g_fpkg_reboot_required)
        return FPKG_PATCH_REBOOT_REQUIRED;
    return firmware < 0x11600000U
           ? install_sdbgp(firmware) : install_msgbuf(firmware);
}

static int run_install_locked(void)
{
    int result;

    fpkg_bootstrap_reset_success();
    fpkg_critical_notifications_reset();
    /* A53 transport changes the process auth ID and uses the SDK's shared
     * kernel R/W pipe. Keep ShellUI patching out until transport shutdown. */
    kstuff_krw_lock();
    a53_transport_shutdown();
    result = install_patch();
    a53_transport_shutdown();
    kstuff_krw_unlock();
    g_key_hook_verified = result == FPKG_PATCH_SUCCESS_KEYED;
    if(g_key_hook_verified)
    {
        klog_printf("kstuff-ng: fpkg: A53 key hook for encrypted FPKGs verified\n");
        result = FPKG_PATCH_SUCCESS;
    }
    /* A transport may report an uncertain A53 state while returning a
     * generic failure. Never schedule another install after that. */
    if(result != FPKG_PATCH_SUCCESS && fpkg_has_critical_notification())
        result = FPKG_PATCH_REBOOT_REQUIRED;
    g_patch_installed = result == 0;
    if(result == FPKG_PATCH_REBOOT_REQUIRED)
    {
        g_fpkg_reboot_required = 1;
        if(!fpkg_has_critical_notification())
            fpkg_notify_critical("[!] CRITICAL FPKG install error: A53 state may be modified; reboot is required before another attempt");
    }
    else if(result != 0)
        install_stage_failed("complete installation", result);
    return result;
}

static unsigned system_state(uint64_t pattern)
{
    return (unsigned)(pattern & 0xffffU);
}

static int system_state_allows_fpkg(unsigned state)
{
    return state == SYSTEM_STATE_WORKING ||
           state == SYSTEM_STATE_MAIN_ON_STANDBY;
}

static int system_status_requests_standby(uint64_t status)
{
    return (status & SYSTEM_STATUS_ENTER_STANDBY_REQUEST) != 0 &&
           (status & (SYSTEM_STATUS_TURN_OFF_REQUEST |
                      SYSTEM_STATUS_REBOOT_REQUEST)) == 0;
}

/* Only SHUTDOWN_ON_GOING (100) and explicit TURN_OFF / REBOOT request bits
 * identify full power-off or reboot. Do not treat ShellUI's generic 0x200000
 * bit as full shutdown, because ShellUI also sets it when entering Rest Mode. */
static int system_status_requests_full_shutdown(unsigned state, uint64_t status)
{
    return state == SYSTEM_STATE_SHUTDOWN_ON_GOING ||
           (status & (SYSTEM_STATUS_TURN_OFF_REQUEST |
                      SYSTEM_STATUS_REBOOT_REQUEST)) != 0;
}

static int open_named_state_flag(const char *name,
                                 kernel_event_flag_t *event_flag,
                                 uint64_t *pattern)
{
    *event_flag = -1;
    if(sceKernelOpenEventFlag(event_flag, name) < 0)
        return -1;
    if(sceKernelPollEventFlag(*event_flag, EVENT_FLAG_ALL_BITS,
                              EVENT_FLAG_WAITMODE_OR, pattern) < 0)
    {
        sceKernelCloseEventFlag(*event_flag);
        *event_flag = -1;
        return -1;
    }
    return 0;
}

static int open_system_state_flag(kernel_event_flag_t *event_flag,
                                  uint64_t *pattern)
{
    return open_named_state_flag(SYSTEM_STATE_FLAG_NAME, event_flag, pattern);
}

static int open_system_status_flag(kernel_event_flag_t *event_flag,
                                   uint64_t *pattern)
{
    return open_named_state_flag(SYSTEM_STATUS_FLAG_NAME, event_flag, pattern);
}

static int system_snapshot_allows_fpkg(struct power_monitor_state *monitor)
{
    uint64_t pattern = 0;
    uint64_t status = 0;
    if(monitor->event_flag < 0 ||
       sceKernelPollEventFlag(monitor->event_flag, EVENT_FLAG_ALL_BITS,
                              EVENT_FLAG_WAITMODE_OR, &pattern) < 0)
        return 0;
    unsigned state = system_state(pattern);
    if(!system_state_allows_fpkg(state))
        return 0;
    if(monitor->status_flag >= 0 &&
       sceKernelPollEventFlag(monitor->status_flag, EVENT_FLAG_ALL_BITS,
                              EVENT_FLAG_WAITMODE_OR, &status) == 0 &&
       system_status_requests_full_shutdown(state, status))
        return 0;
    return 1;
}

/* Zero means ready was published.  A positive result means installation
 * completed but the system left WORKING before readiness could be enabled;
 * the monitor should wait for the next stable WORKING state. */
static int restore_fpkg_ready(struct power_monitor_state *monitor,
                              int reuse_verified_patch)
{
    int result;
    int state_changed = 0;
    int ready_publish_failed;

    pthread_mutex_lock(&g_fpkg_mutex);
    if(publish_ready(0))
    {
        g_patch_installed = 0;
        notify("FPKG patch installation failed. FPKG is disabled.");
        pthread_mutex_unlock(&g_fpkg_mutex);
        return -1;
    }
    if(reuse_verified_patch && !g_fpkg_reboot_required)
    {
        result = 0;
        g_patch_installed = 1;
    }
    else
    {
        if((kernel_get_fw_version() & 0xffff0000U) >= 0x11600000U)
            klog_printf("kstuff-ng: fpkg: Installing FPKG patch. Please wait...\n");
        notify("Installing FPKG patch. Please wait...");
        result = run_install_locked();
    }
    if(g_patch_installed && !system_snapshot_allows_fpkg(monitor))
    {
        /* Keep the gate closed if suspend started during the slow A53
         * transaction.  A later stable WORKING sample may safely recheck. */
        g_patch_installed = 0;
        state_changed = 1;
    }
    /* Retained mounts own synthetic key pairs. Never reset their lifetime
     * counter while publishing readiness after a sleep cycle. */
    ready_publish_failed = publish_ready(g_patch_installed);
    /* With an encrypted FPKG mounted, the kernel side needs a lock that is held
     * for a moment now and then. Without the key hook, EBUSY is final. */
    for(unsigned i = 0; ready_publish_failed && errno == EBUSY &&
                        g_key_hook_verified && i < FPKG_READY_RETRIES; ++i)
    {
        usleep(FPKG_READY_RETRY_INTERVAL_US);
        ready_publish_failed = publish_ready(g_patch_installed);
    }
    if(ready_publish_failed)
        g_patch_installed = 0;
    if(!reuse_verified_patch || !g_patch_installed)
    {
        if(ready_publish_failed && !result && !state_changed)
        {
            klog_printf("kstuff-ng: fpkg: [!] FPKG patch installed, but readiness was refused\n");
            notify("FPKG patch installed, but kstuff refused to enable it. FPKG is disabled.");
        }
        else if(!g_patch_installed)
            notify("FPKG patch installation failed. FPKG is disabled.");
        else if(g_key_hook_supported && !g_key_hook_verified)
        {
            klog_printf("kstuff-ng: fpkg: FPKG patch installed without encrypted FPKG support.\n");
            notify("FPKG patch installed, but encrypted FPKGs will not work.");
        }
        else
        {
            unsigned cycle, lane;
            const int has_attempt = fpkg_bootstrap_get_success(&cycle, &lane);
            if(has_attempt)
            {
                klog_printf("kstuff-ng: fpkg: FPKG patch installed successfully (%u/%u).\n",
                            cycle, lane);
                notify("FPKG patch installed successfully (%u/%u).", cycle, lane);
            }
            else
            {
                klog_printf("kstuff-ng: fpkg: FPKG patch installed successfully.\n");
                notify("FPKG patch installed successfully.");
            }
        }
    }
    pthread_mutex_unlock(&g_fpkg_mutex);
    /* A transition to sleep closes readiness; revalidate on the next stable
     * WORKING edge. Unconfirmed writes latch reboot in run_install_locked. */
    if(state_changed)
        return 1;
    if(ready_publish_failed && result == 0)
        return FPKG_READY_REFUSED;
    return result == 0 ? 0 : -1;
}

/* The patch needs no reinstall, so this only repeats the readiness request. It
 * succeeds once the last encrypted FPKG is gone. The next wake or gate request
 * validates everything again and ends it. */
static void retry_refused_readiness(struct power_monitor_state *monitor)
{
    if(!monitor->ready_refused || monitor->await_resume_request ||
       monitor->resume_requested || monitor->early_resume_failed ||
       ++monitor->refused_ready_polls < FPKG_REFUSED_READY_POLLS)
        return;
    monitor->refused_ready_polls = 0;
    if(!system_snapshot_allows_fpkg(monitor))
        return;
    pthread_mutex_lock(&g_fpkg_mutex);
    int ready = publish_ready(1) == 0;
    g_patch_installed = ready;
    pthread_mutex_unlock(&g_fpkg_mutex);
    if(!ready)
        return;
    monitor->ready_refused = 0;
    monitor->gate_closed = 0;
    monitor->patch_reuse = FPKG_PATCH_REUSE_VERIFIED;
    klog_printf("kstuff-ng: fpkg: readiness accepted; FPKG is available again\n");
}

static int fpkg_manager_suspend(void)
{
    int result;

    pthread_mutex_lock(&g_fpkg_mutex);
    g_patch_installed = 0;
    result = publish_ready(0);
    kstuff_krw_lock();
    a53_transport_shutdown();
    kstuff_krw_unlock();
    pthread_mutex_unlock(&g_fpkg_mutex);
    return result;
}

enum {
    KERNEL_LIST_LIMIT = 512U,
    PROC_THREADS = 0x10U,
    PROC_PID = 0xbcU,
    THREAD_NEXT = 0x10U,
    THREAD_WCHAN = 0xf8U,
    THREAD_WMESG = 0x100U,
    THREAD_NVCSW = 0x220U,
    THREAD_RUNTIME = 0x238U,
    THREAD_NAME = 0x294U,
    SETTLE_THREADS_MAX = 32U,
    SETTLE_IDLE_POLLS = 15U,
    SETTLE_IDLE_POLLS_AFTER_ACTIVE = 20U,
    SETTLE_BLIND_POLLS = 100U,
    /* The ShellCore gate gives up after 60 s and the install can take over 20 s of it. */
    SETTLE_MAX_POLLS = 250U,
};

struct settle_thread {
    uint64_t td;
    int swap_io;
    uint64_t wchan, wmesg, nvcsw, runtime;
};

/* Returns 1 if the thread ran since the last sample, or is not parked. */
static int settle_thread_active(struct settle_thread *thread)
{
    struct settle_thread now = *thread;
    if(read_early_u64(now.td + THREAD_WCHAN, &now.wchan) ||
       read_early_u64(now.td + THREAD_WMESG, &now.wmesg) ||
       read_early_u64(now.td + THREAD_NVCSW, &now.nvcsw) ||
       read_early_u64(now.td + THREAD_RUNTIME, &now.runtime))
        return 0;
    int active = !now.wchan || now.wchan != thread->wchan ||
                 now.wmesg != thread->wmesg || now.nvcsw != thread->nvcsw ||
                 now.runtime != thread->runtime;
    *thread = now;
    if(!active && now.swap_io)
    {
        /* Any other wait message means a swap transfer is still in flight. */
        char message[7] = {0};
        active = read_early_kernel(now.wmesg, message, sizeof(message)) ||
                 memcmp(message, "SWPIO0", sizeof(message)) != 0;
    }
    return active;
}

static unsigned collect_settle_threads(struct settle_thread *threads)
{
    uint64_t proc = 0, td = 0;
    if(!KERNEL_ADDRESS_ALLPROC ||
       read_early_u64((uint64_t)KERNEL_ADDRESS_ALLPROC, &proc))
        return 0;
    for(unsigned i = 0;; ++i)
    {
        uint32_t pid = 0;
        if(i == KERNEL_LIST_LIMIT || (proc >> 48) != 0xffff ||
           read_early_kernel(proc + PROC_PID, &pid, sizeof(pid)))
            return 0;
        if(!pid)
            break;
        if(read_early_u64(proc, &proc))
            return 0;
    }
    if(read_early_u64(proc + PROC_THREADS, &td))
        return 0;
    unsigned count = 0;
    for(unsigned i = 0; i < KERNEL_LIST_LIMIT && count < SETTLE_THREADS_MAX &&
                        (td >> 48) == 0xffff; ++i)
    {
        char name[20] = {0};
        if(read_early_kernel(td + THREAD_NAME, name, sizeof(name) - 1))
            break;
        int swap_io = strcmp(name, "SceAppswapIo") == 0;
        if(swap_io || strncmp(name, "SceAppswapComp", 14) == 0 ||
           strncmp(name, "SceTaskQ: a53mm", 15) == 0)
            threads[count++] = (struct settle_thread){.td = td, .swap_io = swap_io};
        if(read_early_u64(td + THREAD_NEXT, &td))
            break;
    }
    return count;
}

/* Waking with swapped-out apps restores their A53 contexts. If our install's coredump IPC overlaps that, a53mm times out and panics, so let those kernel threads go idle first.
 * Returns 1 if the console left an awake state while waiting. */
static int wait_for_app_swap_idle(struct power_monitor_state *monitor)
{
    struct settle_thread threads[SETTLE_THREADS_MAX];
    kstuff_krw_lock();
    unsigned count = collect_settle_threads(threads);
    kstuff_krw_unlock();
    unsigned target = count ? SETTLE_IDLE_POLLS : SETTLE_BLIND_POLLS;
    unsigned quiet = 0, polls = 0;
    while(quiet < target && polls < SETTLE_MAX_POLLS)
    {
        if(!system_snapshot_allows_fpkg(monitor))
            return 1;
        int active = 0;
        kstuff_krw_lock();
        for(unsigned i = 0; i < count; ++i)
            active |= settle_thread_active(&threads[i]);
        kstuff_krw_unlock();
        /* The first sample only sets the baseline. */
        if(active && polls)
            target = SETTLE_IDLE_POLLS_AFTER_ACTIVE;
        quiet = active ? 0 : quiet + 1;
        ++polls;
        usleep(POWER_POLL_INTERVAL_US);
    }
    klog_printf("kstuff-ng: fpkg-resume: app swap %s after %u ms threads=%u\n",
                quiet >= target ? "settled" : "still busy; continuing",
                polls * (POWER_POLL_INTERVAL_US / 1000U), count);
    return 0;
}

static int fpkg_manager_resume(struct power_monitor_state *monitor)
{
    int reuse = monitor->patch_reuse == FPKG_PATCH_REUSE_REJECTED &&
                !monitor->early_resume_failed && !monitor->resume_mount_count;
    monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    monitor->ready_refused = 0;
    klog_printf("kstuff-ng: fpkg-resume: %s\n",
                reuse ? "preparation rejected; reusing verified FPKG patch"
                      : "manager: validation begin");
    if(!reuse && monitor->resume_requested == FPKG_RESUME_REQUEST &&
       (kernel_get_fw_version() >> 16) >= 0x1160U &&
       wait_for_app_swap_idle(monitor))
        return 1;
    int result = restore_fpkg_ready(monitor, reuse);
    if(!result)
        monitor->patch_reuse = FPKG_PATCH_REUSE_VERIFIED;
    klog_printf("kstuff-ng: fpkg-resume: manager: validation end rc=%d\n", result);
    load_stamp("fpkg validation end");
    return result;
}

static void power_monitor_fail_closed(struct power_monitor_state *monitor,
                                      int reset_after_resume)
{
    if(!reset_after_resume)
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    if(!monitor->gate_closed && fpkg_manager_suspend() == 0)
        monitor->gate_closed = 1;
    monitor->validation_required = 1;
    if(reset_after_resume)
    {
        if(g_resume_gate >= 0)
            monitor->await_resume_request =
                monitor->resume_requested != FPKG_RESUME_REQUEST &&
                monitor->resume_requested != FPKG_SUSPEND_CANCEL;
    }
}

static void complete_resume_gate_request(struct power_monitor_state *monitor,
                                          int ready)
{
    if(!monitor->resume_requested)
        return;
    if(ready && monitor->resume_requested != FPKG_SUSPEND_PREPARE)
    {
        if(!system_snapshot_allows_fpkg(monitor))
        {
            ready = 0;
            monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
            monitor->gate_closed = fpkg_manager_suspend() == 0;
            monitor->validation_required = 1;
            monitor->await_resume_request = 1;
        }
    }
    uint64_t result = ready ? FPKG_RESUME_READY : FPKG_RESUME_FAILED;
    int first_attempt = !monitor->completion_bits;
    monitor->completion_bits = FPKG_RESUME_ACK | result | FPKG_RESUME_IDLE;
    if(sceKernelSetEventFlag(g_resume_gate, monitor->completion_bits))
    {
        if(first_attempt)
            klog_printf("kstuff-ng: fpkg-resume: completion publication failed; retaining response\n");
        return;
    }
    klog_printf("kstuff-ng: fpkg-resume: request=0x%x %s\n",
               monitor->resume_requested, ready ? "confirmed" : "denied");
    monitor->resume_requested = 0;
    monitor->completion_bits = 0;
}

/* Pending ShellCore gates can otherwise wait for their 5 s suspend or
 * 60 s resume timeout while power-off is underway. Reject only via event
 * flags: no A53, mount, security flag, or regular resume activity. */
static void reject_power_gate_for_shutdown(struct power_monitor_state *monitor)
{
    if(g_resume_gate < 0)
        return;

    if(monitor->resume_requested)
    {
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(monitor->completion_bits)
    {
        monitor->completion_bits = FPKG_RESUME_ACK |
                                   FPKG_RESUME_FAILED | FPKG_RESUME_IDLE;
        if(!sceKernelSetEventFlag(g_resume_gate, monitor->completion_bits))
            monitor->completion_bits = 0;
        return;
    }

    uint64_t pending = 0;
    if(sceKernelPollEventFlag(g_resume_gate, FPKG_POWER_REQUESTS,
                              EVENT_FLAG_WAITMODE_OR, &pending) < 0)
        return;
    pending &= FPKG_POWER_REQUESTS;
    if(!pending)
        return;

    if(sceKernelClearEventFlag(g_resume_gate,
                               ~(FPKG_POWER_REQUESTS | FPKG_RESUME_IDLE)))
    {
        (void)sceKernelSetEventFlag(g_resume_gate,
            FPKG_RESUME_ACK | FPKG_RESUME_FAILED | FPKG_RESUME_IDLE);
        return;
    }
    monitor->resume_requested = (int)pending;
    monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    complete_resume_gate_request(monitor, 0);
}

static int restore_sleep_security_flag(struct power_monitor_state *monitor)
{
    if(!monitor->security_flag_restore_pending)
        return 0;
    uint32_t flags = 0;
    kstuff_krw_lock();
    int failed = kernel_get_secflags(&flags) ||
                 ((flags & FPKG_SLEEP_SECURITY_FLAG) == 0 &&
                  kernel_set_secflags(flags | FPKG_SLEEP_SECURITY_FLAG));
    kstuff_krw_unlock();
    if(failed)
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags bit 0x04 restore failed; reboot required\n");
        return -1;
    }
    monitor->security_flag_restore_pending = 0;
    klog_printf("kstuff-ng: fpkg-resume: security_flags bit 0x04 restored\n");
    return 0;
}

static int clear_sleep_security_flag(struct power_monitor_state *monitor)
{
    if(!KERNEL_ADDRESS_SECURITY_FLAGS)
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags unavailable; denying suspend\n");
        return -1;
    }
    uint32_t flags = 0;
    int clear_failed = 0;
    kstuff_krw_lock();
    int read_failed = kernel_get_secflags(&flags);
    if(!read_failed && (flags & FPKG_SLEEP_SECURITY_FLAG))
    {
        monitor->security_flag_restore_pending = 1;
        clear_failed = kernel_set_secflags(flags & ~FPKG_SLEEP_SECURITY_FLAG);
    }
    kstuff_krw_unlock();
    if(read_failed)
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags unavailable; denying suspend\n");
        return -1;
    }
    if((flags & FPKG_SLEEP_SECURITY_FLAG) == 0)
        return 0;
    if(clear_failed)
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags bit 0x04 clear failed; denying suspend\n");
        (void)restore_sleep_security_flag(monitor);
        return -1;
    }
    klog_printf("kstuff-ng: fpkg-resume: security_flags bit 0x04 cleared for suspend\n");
    return 0;
}

static void poll_power_gate_request(struct power_monitor_state *monitor,
                                    int working, unsigned state)
{
    if(g_resume_gate < 0)
        return;
    if(monitor->completion_bits)
    {
        complete_resume_gate_request(monitor,
            (monitor->completion_bits & FPKG_RESUME_READY) != 0);
        return;
    }
    uint64_t request = 0;
    int rc = sceKernelPollEventFlag(g_resume_gate, FPKG_POWER_REQUESTS,
                                    EVENT_FLAG_WAITMODE_OR, &request);
    request &= FPKG_POWER_REQUESTS;
    if(rc != 0 || !request)
    {
        monitor->deferred_resume_polls = 0;
        return;
    }
    /* A deferred request keeps the time it was first seen. */
    if(request == FPKG_RESUME_REQUEST && !monitor->deferred_resume_polls)
        monitor->resume_seen_ms = monotonic_ms();
    if(request == FPKG_RESUME_REQUEST && !working)
    {
        /* Before the first awake observation the payload is still starting
         * with the OS. Wait for WORKING/MAIN_ON_STANDBY instead of denying a
         * boot-time request with EIO. */
        if(!monitor->awake_seen)
        {
            monitor->deferred_resume_polls = 0;
            return;
        }
        /* Give OnResume a bounded grace window to publish WORKING or
         * MAIN_ON_STANDBY. If the system stays in a non-awake state, deny the
         * request explicitly so IDLE is restored instead of stranding
         * ShellCore in a 60 s timeout and wedging subsequent suspend gates. */
        if(++monitor->deferred_resume_polls < FPKG_RESUME_NONAWAKE_GRACE_POLLS)
            return;
        monitor->deferred_resume_polls = 0;
        if(sceKernelClearEventFlag(g_resume_gate,
                                   ~(FPKG_POWER_REQUESTS | FPKG_RESUME_IDLE)))
        {
            (void)sceKernelSetEventFlag(g_resume_gate,
                FPKG_RESUME_ACK | FPKG_RESUME_FAILED | FPKG_RESUME_IDLE);
            return;
        }
        monitor->resume_requested = (int)request;
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        /* ShellCore only emits FPKG_RESUME_REQUEST after leaving S3; restore
         * bit 0x04 so a timed-out non-awake denial never strands future
         * re-validation or Rest Mode suspend gates. */
        (void)restore_sleep_security_flag(monitor);
        if(state == ~0U)
            klog_printf("kstuff-ng: fpkg-resume: [!] denying resume request; system state unavailable\n");
        else
            klog_printf("kstuff-ng: fpkg-resume: [!] denying resume request in non-awake state=%u\n",
                       state);
        complete_resume_gate_request(monitor, 0);
        return;
    }
    monitor->deferred_resume_polls = 0;
    if(sceKernelClearEventFlag(g_resume_gate,
                               ~(FPKG_POWER_REQUESTS | FPKG_RESUME_IDLE)))
    {
        (void)sceKernelSetEventFlag(g_resume_gate,
            FPKG_RESUME_ACK | FPKG_RESUME_FAILED | FPKG_RESUME_IDLE);
        return;
    }
    monitor->resume_requested = (int)request;
    if(request == FPKG_SUSPEND_PREPARE)
    {
        if(monitor->security_flag_restore_pending)
        {
            klog_printf("kstuff-ng: fpkg-resume: [!] previous security_flags restore pending; denying suspend\n");
            complete_resume_gate_request(monitor, 0);
            return;
        }
        enum fpkg_patch_reuse previous = monitor->patch_reuse;
        /* Invalidate before ACK: even a lost successful ACK may have allowed
         * native suspend. Only a clean rejection preserves the old patch. */
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        int result = prepare_suspend_contexts(monitor);
        if(!result)
        {
            result = clear_sleep_security_flag(monitor);
            if(result && monitor->early_resume_armed)
            {
                kstuff_krw_lock();
                if(restore_resume_args(monitor, 0))
                {
                    monitor->early_resume_failed = 1;
                    klog_printf("kstuff-ng: fpkg-resume: callback rollback failed after security_flags error; reboot required\n");
                }
                else
                {
                    clear_resume_shadow_state(monitor);
                }
                kstuff_krw_unlock();
            }
        }
        if(result && previous != FPKG_PATCH_REUSE_NONE &&
           !monitor->early_resume_failed && !monitor->resume_mount_count)
            monitor->patch_reuse = FPKG_PATCH_REUSE_REJECTED;
        complete_resume_gate_request(monitor, result == 0);
        return;
    }
    if(request != FPKG_RESUME_REQUEST && request != FPKG_SUSPEND_CANCEL)
    {
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(restore_sleep_security_flag(monitor))
    {
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(request == FPKG_SUSPEND_CANCEL)
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    monitor->await_resume_request = 0;
    uint64_t count = 0;
    if(query_retained_fpkg_count(&count))
    {
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        monitor->await_resume_request = 1;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    monitor->no_retained_mounts = !count && request == FPKG_RESUME_REQUEST;
    if(!count)
    {
        /* The mount owns the callback entries. Once its key-pair lifetime
         * ends, saved entry addresses may already have been freed. */
        clear_resume_shadow_state(monitor);
        /* The patch is reinstalled on every wake. Resuming apps before that is done could collide with the A53 install. */
        monitor->validation_required = 1;
        if(request == FPKG_RESUME_REQUEST)
            klog_printf("kstuff-ng: fpkg-resume: no retained FPKG mounts; holding app resume\n");
        return;
    }
    if(monitor->resume_mount_count && count != monitor->resume_mount_count)
    {
        klog_printf("kstuff-ng: fpkg-resume: retained mounts changed expected=%u pairs=%llu\n",
                   monitor->resume_mount_count, (unsigned long long)count);
        monitor->early_resume_failed = 1;
    }
    int restore_ctx_failed = 0;
    if(!monitor->early_resume_failed && monitor->early_resume_armed)
    {
        kstuff_krw_lock();
        restore_ctx_failed = restore_resume_contexts(monitor);
        kstuff_krw_unlock();
    }
    if(monitor->early_resume_failed || restore_ctx_failed)
    {
        monitor->early_resume_failed = 1;
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        klog_printf("kstuff-ng: fpkg-resume: early callback context unavailable; denying app resume\n");
        monitor->await_resume_request = 1;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    monitor->validation_required = 1;
    klog_printf("kstuff-ng: fpkg-resume: %s\n",
                request == FPKG_SUSPEND_CANCEL
                    ? "native suspend failed; restoring FPKG readiness"
                    : "fresh ShellCore request; holding app resume");
}

static void *power_monitor_main(void *arg)
{
    struct power_monitor_state *monitor = arg;
    unsigned previous_state = ~0U;
    uint64_t previous_status = ~0ULL;

    for(;;)
    {
        uint64_t pattern = 0;
        uint64_t status = 0;

        if(monitor->event_flag < 0)
        {
            if(open_system_state_flag(&monitor->event_flag, &pattern))
            {
                /* If shutdown was already seen, do not fall back into A53
                 * cleanup when SceSystemStateMgrInfo disappears during off. */
                if(!fpkg_manager_shutting_down())
                {
                    power_monitor_fail_closed(monitor, 0);
                    poll_power_gate_request(monitor, 0, ~0U);
                }
                else
                    reject_power_gate_for_shutdown(monitor);
                usleep(POWER_POLL_INTERVAL_US);
                continue;
            }
        }
        else if(sceKernelPollEventFlag(monitor->event_flag,
                                       EVENT_FLAG_ALL_BITS,
                                       EVENT_FLAG_WAITMODE_OR,
                                       &pattern) < 0)
        {
            /* Preserve a previously observed shutdown across a lost event
             * handle; only an actual WORKING observation may lift the guard. */
            if(!fpkg_manager_shutting_down())
            {
                power_monitor_fail_closed(monitor, 0);
                poll_power_gate_request(monitor, 0, ~0U);
            }
            else
                reject_power_gate_for_shutdown(monitor);
            sceKernelCloseEventFlag(monitor->event_flag);
            monitor->event_flag = -1;
            usleep(POWER_POLL_INTERVAL_US);
            continue;
        }

        /* SceSystemStateMgrStatus reports power requests before the state value
         * always changes. Poll it best-effort; if unavailable, fall back to
         * SceSystemStateMgrInfo alone. */
        if(monitor->status_flag < 0)
        {
            if(open_system_status_flag(&monitor->status_flag, &status) != 0)
                monitor->status_flag = -1;
        }
        else if(sceKernelPollEventFlag(monitor->status_flag,
                                       EVENT_FLAG_ALL_BITS,
                                       EVENT_FLAG_WAITMODE_OR, &status) < 0)
        {
            sceKernelCloseEventFlag(monitor->status_flag);
            monitor->status_flag = -1;
            status = 0;
        }

        unsigned state = system_state(pattern);
        int standby_request = system_status_requests_standby(status);
        int full_shutdown = system_status_requests_full_shutdown(state, status);
        int working = system_state_allows_fpkg(state) && !full_shutdown;
        int was_shutting_down = fpkg_manager_shutting_down();
        if(state == SYSTEM_STATE_SHUTDOWN_ON_GOING)
            monitor->shutdown_from_state100 = 1;
        else if(state == SYSTEM_STATE_WORKING && !standby_request)
            monitor->shutdown_from_state100 = 0;
        /* A later OFF/unknown state must not release shutdown quiescence.
         * Resume only after the OS explicitly reports WORKING again, or when
         * an explicit rest-mode standby request/state identifies rest. */
        int shutting_down = full_shutdown ||
                            (was_shutting_down &&
                             (monitor->shutdown_from_state100 ||
                              (state != SYSTEM_STATE_WORKING &&
                               state != SYSTEM_STATE_MAIN_ON_STANDBY &&
                               !standby_request)));
        if(working)
            monitor->awake_seen = 1;
        __atomic_store_n(&g_shutdown_in_progress, shutting_down, __ATOMIC_RELEASE);
        if(state != previous_state || status != previous_status)
        {
            klog_printf("kstuff-ng: fpkg-resume: manager: state=%u status=0x%llx pattern=0x%llx\n",
                       state, (unsigned long long)status,
                       (unsigned long long)pattern);
            previous_state = state;
            previous_status = status;
        }
        if(shutting_down)
        {
            if(!was_shutting_down)
            {
                klog_printf("kstuff-ng: lifecycle: SHUTDOWN_ON_GOING; "
                            "closing FPKG readiness and A53 transport\n");
                power_monitor_fail_closed(monitor, 0);
            }
            /* Full shutdown is not rest. Leave resident hooks mapped and
             * reject outstanding gate requests so ShellCore never waits 60 s. */
            reject_power_gate_for_shutdown(monitor);
            usleep(POWER_POLL_INTERVAL_US);
            continue;
        }
        if(was_shutting_down)
        {
            klog_printf("kstuff-ng: lifecycle: left SHUTDOWN_ON_GOING; "
                        "monitor resumed state=%u\n", state);
            if(working && monitor->security_flag_restore_pending)
                (void)restore_sleep_security_flag(monitor);
        }
        /* WORKING or MAIN_ON_STANDBY is published inside OnResume. Do not
         * start an A53 transaction there: it can occupy this sole request
         * consumer before ShellCore reaches the gate. Consume app-resume
         * requests only in awake states; synchronous preparation must also
         * work before suspend. */
        poll_power_gate_request(monitor, working, state);
        if(!working)
        {
            if(state == SYSTEM_STATE_INITIALIZING ||
               state == SYSTEM_STATE_INVALID)
                power_monitor_fail_closed(monitor, 0);
            else
                power_monitor_fail_closed(monitor, 1);
        }
        else if(!monitor->security_flag_restore_pending &&
                monitor->validation_required && !monitor->await_resume_request)
        {
            /* Recheck the live state and status immediately before touching
             * the A53 transport. The request is serialized after OnResume. */
            if(!system_snapshot_allows_fpkg(monitor))
                power_monitor_fail_closed(monitor, 0);
            else
            {
                int result = fpkg_manager_resume(monitor);
                int worker_restore_failed = 0;
                /* Unmounting waits for these workers, so wake them even if
                 * readiness was refused. They start no reads by themselves. */
                if(result == 0 || result == FPKG_READY_REFUSED)
                {
                    kstuff_krw_lock();
                    worker_restore_failed = resume_original_fpkg_workers(monitor);
                    kstuff_krw_unlock();
                }
                if(worker_restore_failed)
                {
                    klog_printf("kstuff-ng: fpkg-resume: original FPKG worker restore failed\n");
                    (void)fpkg_manager_suspend();
                    monitor->early_resume_failed = 1;
                    monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
                    result = -1;
                }
                if(result == 0)
                {
                    monitor->validation_required = 0;
                    monitor->gate_closed = 0;
                    complete_resume_gate_request(monitor, 1);
                }
                else if(result > 0)
                {
                    /* The system left WORKING/MAIN_ON_STANDBY during APPSWAP
                     * settle or A53 install. Deny any pending resume request
                     * first, then fail closed without latching await_resume_request
                     * prematurely (if a real S3 suspend occurred, the next poll
                     * arms await_resume_request via !working). */
                    complete_resume_gate_request(monitor, 0);
                    power_monitor_fail_closed(monitor, 0);
                }
                else if(result < 0)
                {
                    /* An unconfirmed A53 mutation or publication must not be
                     * retried. The gate remains closed until a later
                     * sleep/resume cycle. */
                    monitor->validation_required = 0;
                    monitor->gate_closed = 1;
                    monitor->ready_refused = result == FPKG_READY_REFUSED;
                    monitor->refused_ready_polls = 0;
                    /* Without an FPKG mount, other apps can still resume safely. */
                    complete_resume_gate_request(monitor, monitor->no_retained_mounts);
                }
                /* Only a resolved attempt gates the repair: result > 0 means the console left WORKING
                   before the install ran and it retries on a later cycle, so it is not done yet. */
                if(result <= 0)
                    __atomic_store_n(&g_initial_install_done, 1, __ATOMIC_RELEASE);
            }
        }
        else
            retry_refused_readiness(monitor);
        usleep(POWER_POLL_INTERVAL_US);
    }
    return NULL;
}

int fpkg_manager_firmware_supported(void)
{
    uint32_t firmware = kernel_get_fw_version() & 0xffff0000U;
    const struct fpkg_firmware_profile *profile =
        fpkg_firmware_profile_for(firmware >> 16);
    if(!profile || !fpkg_patch_firmware_supported(firmware))
        return 0;
    if(!profile->shell_site)
    {
        enum fpkg_target_type target;
        return !detect_console_target(&target) && target != FPKG_TARGET_RETAIL;
    }
    return 1;
}

void fpkg_manager_run_power_monitor(void)
{
    /* If pthread_create failed, the caller remains the gate consumer. */
    (void)power_monitor_main(&g_power_monitor);
}

int fpkg_manager_prepare_resume_gate(void)
{
    uint32_t firmware = kernel_get_fw_version() >> 16;
    const struct fpkg_firmware_profile *profile =
        fpkg_firmware_profile_for(firmware);
    if(!profile)
        return 0;
    enum fpkg_target_type target;
    if(detect_console_target(&target))
        return -1;
    if(target != FPKG_TARGET_RETAIL &&
       target != FPKG_TARGET_TESTKIT &&
       target != FPKG_TARGET_DEVKIT)
        return 0;
    if(target == FPKG_TARGET_RETAIL && !profile->shell_site)
        return 0;
    if(!fpkg_patch_target_supported(firmware << 16, target))
        return 0;
    if(g_resume_gate >= 0)
        return 0;
    kernel_event_flag_t initial_state_flag = -1;
    kernel_event_flag_t initial_status_flag = -1;
    uint64_t initial_pattern = 0;
    uint64_t initial_status = 0;
    int have_initial_state =
        open_system_state_flag(&initial_state_flag, &initial_pattern) == 0;
    int have_initial_status =
        open_system_status_flag(&initial_status_flag, &initial_status) == 0;
    if(have_initial_state)
        sceKernelCloseEventFlag(initial_state_flag);
    if(have_initial_status)
        sceKernelCloseEventFlag(initial_status_flag);
    unsigned initial_state = have_initial_state
        ? system_state(initial_pattern) : SYSTEM_STATE_INVALID;
    if(system_status_requests_full_shutdown(initial_state, initial_status))
    {
        __atomic_store_n(&g_shutdown_in_progress, 1, __ATOMIC_RELEASE);
        klog_printf("kstuff-ng: lifecycle: refusing initial install "
                    "during shutdown/reboot state=%u status=0x%llx\n",
                    initial_state, (unsigned long long)initial_status);
        return -1;
    }
    if(resolve_fpkg_kekcall_target())
        return -1;
    klog_printf("kstuff-ng: fpkg-resume: resident probe enter fw=%04x getpid=%p gate=%p\n",
               firmware, (void *)&getpid, fpkg_kekcall_target);
    uint64_t probe_result = fpkg_kekcall(0, 0, 0, 0, 0, 0,
                                        UINT64_C(0xffffffff00000027));
    klog_printf("kstuff-ng: fpkg-resume: resident probe return=%#llx\n",
               (unsigned long long)probe_result);
    if(probe_result == 0)
    {
        klog_printf("kstuff-ng: fpkg-resume: kstuff already resident; refusing to replace live core memory\n");
        return -1;
    }
    /* OPENABLE | MULTI | FIFO, so the injected ShellCore wrapper can open it. */
    if(sceKernelCreateEventFlag(&g_resume_gate, FPKG_RESUME_EVENT_NAME,
                                0x121U, FPKG_RESUME_IDLE, NULL) < 0)
    {
        g_resume_gate = -1;
        klog_printf("kstuff-ng: fpkg-resume: cannot create gate; startup stopped\n");
        return -1;
    }
    klog_printf("kstuff-ng: fpkg-resume: gate prepared; timeout_us=%u\n",
               (unsigned)FPKG_RESUME_TIMEOUT_US);
    return 0;
}

int fpkg_manager_start_power_monitor(void)
{
    uint64_t pattern = 0;

    if(g_power_monitor_started)
        return 0;
    /* Core is live, but A53 has not been patched yet. The monitor validates
     * the initial installation before it can open FPKG readiness. */
    g_power_monitor.validation_required = 1;
    g_power_monitor.gate_closed = 1;
    g_power_monitor.await_resume_request = 0;
    g_power_monitor.completion_bits = 0;
    clear_resume_shadow_state(&g_power_monitor);
    g_power_monitor.early_resume_failed = 0;
    g_power_monitor.patch_reuse = FPKG_PATCH_REUSE_NONE;
    g_power_monitor.security_flag_restore_pending = 0;
    g_power_monitor.deferred_resume_polls = 0;
    g_power_monitor.awake_seen = 0;
    g_power_monitor.shutdown_from_state100 = 0;
    uint64_t status = 0;
    int have_state =
        open_system_state_flag(&g_power_monitor.event_flag, &pattern) == 0;
    int have_status =
        open_system_status_flag(&g_power_monitor.status_flag, &status) == 0;
    if(!have_status)
        g_power_monitor.status_flag = -1;
    unsigned initial_state = have_state
        ? system_state(pattern) : SYSTEM_STATE_INVALID;
    /* core_main may have completed just as full shutdown began. Use both the
     * state value and the power request bits; do not run A53 transport cleanup
     * in this power-off window. */
    if(system_status_requests_full_shutdown(initial_state, status))
    {
        g_power_monitor.shutdown_from_state100 =
            initial_state == SYSTEM_STATE_SHUTDOWN_ON_GOING;
        __atomic_store_n(&g_shutdown_in_progress, 1, __ATOMIC_RELEASE);
        klog_printf("kstuff-ng: lifecycle: monitor observed initial "
                    "shutdown state=%u status=0x%llx; A53 work quiesced\n",
                    initial_state, (unsigned long long)status);
    }
    else if(!have_state)
    {
        power_monitor_fail_closed(&g_power_monitor, 0);
    }
    else if(!system_state_allows_fpkg(initial_state))
    {
        /* INITIALIZING at boot must not wait for a resume request: keep
         * readiness closed and install the patch once WORKING is reached. */
        if(initial_state == SYSTEM_STATE_INITIALIZING ||
           initial_state == SYSTEM_STATE_INVALID)
            power_monitor_fail_closed(&g_power_monitor, 0);
        else
            power_monitor_fail_closed(&g_power_monitor, 1);
    }
    /* Core readiness starts closed. Never issue a late kernel control write
     * after the initial state sample has already identified full shutdown or
     * while the OS is still initializing. */
    if(!fpkg_manager_shutting_down() &&
       initial_state != SYSTEM_STATE_INITIALIZING &&
       initial_state != SYSTEM_STATE_INVALID && publish_ready(0))
    {
        if(g_power_monitor.event_flag >= 0)
        {
            sceKernelCloseEventFlag(g_power_monitor.event_flag);
            g_power_monitor.event_flag = -1;
        }
        if(g_power_monitor.status_flag >= 0)
        {
            sceKernelCloseEventFlag(g_power_monitor.status_flag);
            g_power_monitor.status_flag = -1;
        }
        notify("FPKG readiness could not be closed. FPKG is disabled.");
        return -1;
    }
    if(pthread_create(&g_power_monitor_thread, NULL, power_monitor_main,
                      &g_power_monitor) != 0)
    {
        if(g_power_monitor.event_flag >= 0)
        {
            sceKernelCloseEventFlag(g_power_monitor.event_flag);
            g_power_monitor.event_flag = -1;
        }
        if(g_power_monitor.status_flag >= 0)
        {
            sceKernelCloseEventFlag(g_power_monitor.status_flag);
            g_power_monitor.status_flag = -1;
        }
        if(!fpkg_manager_shutting_down())
            power_monitor_fail_closed(&g_power_monitor, 0);
        notify("FPKG power monitor thread unavailable; using main thread.");
        /* Caller can safely use the main thread as the gate consumer. */
        return 1;
    }
    (void)pthread_detach(g_power_monitor_thread);
    g_power_monitor_started = 1;
    return 0;
}

int fpkg_manager_wait_initial_install(unsigned timeout_ms)
{
    for(unsigned waited = 0; !__atomic_load_n(&g_initial_install_done, __ATOMIC_ACQUIRE);
        waited += 20)
    {
        if(fpkg_manager_shutting_down())
            return 0;
        if(waited >= timeout_ms)
            return 0;
        usleep(20000);
    }
    return 1;
}
