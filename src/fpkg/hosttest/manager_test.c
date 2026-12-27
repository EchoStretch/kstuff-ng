/* Host test: which readiness flags the kernel gets around installs, sleep and
 * wake, with the A53 installer replaced by scripted results.
 * Run: make test-fpkg-install */
#include "../fpkg_manager.c"

#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, __func__,  \
                    #condition);                                              \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

enum { CLOSED = 0, PLAIN = 1, KEYED = 5 };

static int64_t g_ready = -1;     /* The flags the kernel accepted last. */
static int g_refusals, g_refusal_errno; /* How many ENABLE calls fail, and how. */
static unsigned g_enables, g_slept_us;
static char g_popup[256];
static uint64_t g_active;           /* What QUERY_ACTIVE answers. */
static unsigned g_workers, g_no_sleep_lines, g_accepted_lines;
static int g_worker_error;
static int g_next_result, g_installs, g_critical, g_critical_next;
static uint64_t g_state = SYSTEM_STATE_WORKING, g_state_after_install;
static uint32_t g_firmware = 0x14000000U;

/* One suspended mount: its callback argument, PFS object and I/O worker. */
static uint8_t g_mount[0x200], g_pfs[0x1000], g_worker[0x100];
#define MOUNT_VA  0xffff800000001000ULL
#define PFS_VA    0xffff800000100000ULL
#define WORKER_VA 0xffff800000200000ULL

static uint64_t kernel_call(uint64_t magic, uint64_t command, uint64_t version,
                            uint64_t unused, uint64_t flags, uint64_t token,
                            uint64_t kekcall)
{
    (void)unused;
    CHECK(magic == KSTUFF_FPKG_CONTROL_MAGIC &&
          version == KSTUFF_FPKG_PROTOCOL_VERSION &&
          token == KSTUFF_FPKG_CONTROL_READY_TOKEN &&
          kekcall == KSTUFF_FPKG_CONTROL_KEKCALL);
    if (command == KSTUFF_FPKG_CONTROL_QUERY_ACTIVE)
        return g_active;
    if (command == KSTUFF_FPKG_CONTROL_RESUME_WORKER) {
        CHECK(flags == MOUNT_VA);
        g_workers++;
        if (g_worker_error)
            return UINT64_MAX;
        g_mount[fpkg_firmware_profile_for(0x1400)->pending_offset] = 0;
        g_worker[0xe5] = 0;
        return 0;
    }
    CHECK(command == KSTUFF_FPKG_CONTROL_PATCH_READY);
    if (flags) {
        g_enables++;
        if (g_refusals) {
            /* As libkernel's stub returns a syscall error. */
            g_refusals--;
            g_ready = CLOSED;
            errno = g_refusal_errno;
            return UINT64_MAX;
        }
    }
    g_ready = (int64_t)flags;
    return 0;
}

uint32_t kernel_get_fw_version(void) { return g_firmware; }
int klog_printf(const char *format, ...)
{
    g_no_sleep_lines += strstr(format, "rest mode is refused") != NULL;
    g_accepted_lines += strstr(format, "readiness accepted") != NULL;
    return 0;
}
void notify(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(g_popup, sizeof(g_popup), format, arguments);
    va_end(arguments);
}

/* The monitor never returns, so its sleep ends the test's turn. */
static jmp_buf g_turn;
static int g_monitoring;
static unsigned g_turn_us;
int usleep(useconds_t us)
{
    g_slept_us += us;
    if (g_monitoring && g_slept_us >= g_turn_us)
        longjmp(g_turn, 1);
    return 0;
}
void kstuff_krw_lock(void) {}
void kstuff_krw_unlock(void) {}
void load_stamp(const char *phase) { (void)phase; }
int stat(const char *restrict path, struct stat *restrict st)
{
    (void)path; (void)st;
    errno = ENOENT;
    return -1;
}

enum { STATE_FLAG = 1, GATE_FLAG = 2 };
static uint64_t g_gate;
int sceKernelPollEventFlag(kernel_event_flag_t flag, uint64_t bits,
                           unsigned int mode, uint64_t *result)
{
    (void)mode;
    *result = flag == GATE_FLAG ? g_gate : g_state;
    return *result & bits ? 0 : -1;
}
int sceKernelOpenEventFlag(kernel_event_flag_t *flag, const char *name)
{
    (void)name;
    *flag = STATE_FLAG;
    return 0;
}
int sceKernelCloseEventFlag(kernel_event_flag_t flag) { (void)flag; return 0; }
int sceKernelSetEventFlag(kernel_event_flag_t flag, uint64_t bits)
{
    CHECK(flag == GATE_FLAG);
    g_gate |= bits;
    return 0;
}
int sceKernelClearEventFlag(kernel_event_flag_t flag, uint64_t mask)
{
    CHECK(flag == GATE_FLAG);
    g_gate &= mask;
    return 0;
}

const intptr_t KERNEL_ADDRESS_TEXT_BASE = 0, KERNEL_ADDRESS_DATA_BASE = 0;
const intptr_t KERNEL_ADDRESS_ALLPROC = 0, KERNEL_ADDRESS_SECURITY_FLAGS = 1;
static uint32_t g_secflags = FPKG_SLEEP_SECURITY_FLAG;
int kernel_get_secflags(uint32_t *flags) { *flags = g_secflags; return 0; }
int kernel_set_secflags(uint32_t flags) { g_secflags = flags; return 0; }
int kernel_copyin(const void *data, intptr_t address, size_t size)
{
    (void)data; (void)address; (void)size;
    return -1;
}

int a53_transport_initialize(const struct a53_transport_options *options)
{
    return options->target == FPKG_TARGET_RETAIL ? 0 : -1;
}
void a53_transport_shutdown(void) {}
void a53_transport_make_fpkg(struct fpkg_patch_transport *out, int fast_mode,
                             uint32_t firmware)
{
    (void)fast_mode; (void)firmware;
    memset(out, 0, sizeof(*out));
}
void fpkg_critical_notifications_reset(void) { g_critical = 0; }
int fpkg_has_critical_notification(void) { return g_critical; }
void fpkg_notify_critical(const char *format, ...)
{
    (void)format;
    g_critical = 1;
}
int fpkg_msgbuf_enable(struct fpkg_patch_transport *transport,
                       uint32_t firmware, enum fpkg_target_type target)
{
    (void)transport; (void)firmware; (void)target;
    return 0;
}
/* Only firmware below 11.60 uses these. */
void a53_transport_reset_stats(void) { CHECK(!"old firmware"); }
int a53_transport_get_version(char *out, uint32_t size)
{
    (void)out; (void)size;
    return -1;
}
uint32_t a53_transport_parse_release(const char *version) { (void)version; return 0; }
int a53_transport_enable_grouped_fpkg(struct fpkg_patch_transport *out, uint32_t limit)
{
    (void)out; (void)limit;
    return -1;
}
enum fpkg_target_type fpkg_patch_parse_target(const char *version)
{
    (void)version;
    return FPKG_TARGET_ANY;
}
int fpkg_write_enable(struct fpkg_patch_transport *transport, uint32_t firmware,
                      enum fpkg_target_type target)
{
    (void)transport; (void)firmware; (void)target;
    return -1;
}
int fpkg_patch_firmware_supported(uint32_t firmware) { return firmware == g_firmware; }
int fpkg_patch_target_supported(uint32_t firmware, enum fpkg_target_type target)
{
    return firmware == g_firmware && target == FPKG_TARGET_RETAIL;
}
const char *fpkg_patch_target_name(enum fpkg_target_type target)
{
    (void)target;
    return "";
}
int fpkg_patch_run_target(const struct fpkg_patch_transport *transport,
                          uint32_t firmware, enum fpkg_target_type target,
                          enum fpkg_patch_action action, int idle)
{
    (void)transport;
    CHECK(firmware == g_firmware && target == FPKG_TARGET_RETAIL);
    CHECK(action == FPKG_PATCH_INSTALL && idle);
    CHECK(g_ready == CLOSED); /* Withdrawn before the A53 is touched. */
    g_installs++;
    g_critical = g_critical_next;
    if (g_state_after_install)
        g_state = g_state_after_install;
    return g_next_result;
}

int kernel_copyout(intptr_t address, void *data, size_t size)
{
    const uint64_t from = (uint64_t)address;
    if (from >= PFS_VA && from + size <= PFS_VA + sizeof(g_pfs))
        memcpy(data, g_pfs + (from - PFS_VA), size);
    else if (from >= MOUNT_VA && from + size <= MOUNT_VA + sizeof(g_mount))
        memcpy(data, g_mount + (from - MOUNT_VA), size);
    else if (from >= WORKER_VA && from + size <= WORKER_VA + sizeof(g_worker))
        memcpy(data, g_worker + (from - WORKER_VA), size);
    else
        return -1;
    return 0;
}

static int needs_shadow(uint32_t xts, uint32_t cmac)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(0x1400);
    const uint64_t pfs = PFS_VA;
    memcpy(g_mount + 0x20, &pfs, sizeof(pfs));
    memcpy(g_pfs + profile->pfs_xts_offset, &xts, sizeof(xts));
    memcpy(g_pfs + profile->pfs_cmac_offset, &cmac, sizeof(cmac));
    return synthetic_resume_context(profile, MOUNT_VA);
}

/* The native resume cannot bind any handle pair that kstuff made up. */
static void test_resume_contexts(void)
{
    const uint32_t cmac = KSTUFF_FPKG_CMAC_HANDLE;
    const uint32_t first = KSTUFF_FPKG_KEYED_XTS_HANDLE_0;
    CHECK(needs_shadow(KSTUFF_FPKG_PLAINTEXT_XTS_HANDLE, cmac) == 1);
    CHECK(needs_shadow(first, cmac) == 1);
    CHECK(needs_shadow(first - (FPKG_KEYTAB_ENTRIES - 1), cmac) == 1);
    CHECK(needs_shadow(first - FPKG_KEYTAB_ENTRIES, cmac) == -1);
    CHECK(needs_shadow(first + 1, cmac) == -1);
    CHECK(needs_shadow(first, 0x123) == -1);
    CHECK(needs_shadow(0x122, 0x123) == 0);
}

/* One install from any earlier state; returns what restore_fpkg_ready does. */
static int run(int result, int critical)
{
    g_next_result = result;
    g_critical_next = critical;
    return restore_fpkg_ready(1, 0);
}

static int refuse(int count, int error, int result)
{
    g_refusals = count;
    g_refusal_errno = error;
    g_enables = g_slept_us = 0;
    const int restored = run(result, 0);
    g_refusals = 0;
    return restored;
}

static int popup(const char *text) { return strstr(g_popup, text) != NULL; }

static void test_refused_readiness(void)
{
    /* A busy lock in the kernel side is waited for, for about two seconds. */
    CHECK(refuse(1, EBUSY, FPKG_PATCH_SUCCESS_KEYED) == 0 && g_ready == KEYED);
    CHECK(g_enables == 2 && popup("successfully"));
    CHECK(refuse(40, EBUSY, FPKG_PATCH_SUCCESS_KEYED) == 0 && g_ready == KEYED);
    CHECK(g_slept_us == 2000000);
    CHECK(refuse(1000, EBUSY, FPKG_PATCH_SUCCESS_KEYED) == FPKG_READY_REFUSED &&
          g_ready == CLOSED);
    CHECK(g_enables == 41 && popup("refused to enable"));
    /* Any other error is final, and so is EBUSY without the key hook: then it
     * means that an encrypted FPKG is mounted. */
    CHECK(refuse(1, EFAULT, FPKG_PATCH_SUCCESS_KEYED) == FPKG_READY_REFUSED &&
          g_ready == CLOSED);
    CHECK(g_enables == 1 && !g_slept_us && popup("refused to enable"));
    CHECK(refuse(1, EBUSY, FPKG_PATCH_SUCCESS) == FPKG_READY_REFUSED &&
          g_ready == CLOSED);
    CHECK(g_enables == 1 && !g_slept_us && popup("refused to enable"));
    CHECK(!g_fpkg_reboot_required && !g_patch_installed);
    /* A refused sleep takes the same way back. */
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0);
    CHECK(fpkg_manager_suspend() == 0 && g_ready == CLOSED);
    g_refusals = 3;
    g_refusal_errno = EBUSY;
    CHECK(restore_fpkg_ready(1, 1) == 0 && g_ready == KEYED && !g_refusals);
}

static void test_popups(void)
{
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0 && popup("installed successfully"));
    CHECK(run(FPKG_PATCH_SUCCESS, 0) == 0 && popup("encrypted FPKGs will not work"));
    CHECK(run(FPKG_PATCH_FAILURE, 0) == -1 && popup("installation failed"));
    /* Firmware without a key hook keeps its message. */
    g_firmware = 0x14100000U;
    CHECK(run(FPKG_PATCH_SUCCESS, 0) == 0 && popup("installed successfully"));
    CHECK(g_ready == PLAIN);
    g_firmware = 0x14000000U;
}

static struct power_monitor_state *const g_monitor = &g_power_monitor;

/* Runs the monitor's loop for a while. */
static void monitor_for(unsigned ms)
{
    g_slept_us = 0;
    g_turn_us = ms * 1000U;
    g_monitoring = 1;
    if (!setjmp(g_turn))
        power_monitor_main(g_monitor);
    g_monitoring = 0;
}

/* A ShellCore request, as in fpkg_resume.asm. Returns READY or FAILED. */
static uint64_t gate_request(uint64_t request, unsigned ms)
{
    CHECK(g_gate == FPKG_RESUME_IDLE);
    g_gate = request;
    monitor_for(ms);
    const uint64_t answer = g_gate;
    CHECK((answer & (FPKG_RESUME_ACK | FPKG_RESUME_IDLE)) ==
          (FPKG_RESUME_ACK | FPKG_RESUME_IDLE));
    g_gate = FPKG_RESUME_IDLE;
    return answer & (FPKG_RESUME_READY | FPKG_RESUME_FAILED);
}

enum { WAKE_MS = 30000 }; /* Includes the wait for app swaps. */

/* A loaded console with the key hook in place. */
static void start_monitor(void)
{
    memset(g_monitor, 0, sizeof(*g_monitor));
    g_monitor->event_flag = -1;
    g_monitor->validation_required = g_monitor->gate_closed = 1;
    g_resume_gate = GATE_FLAG;
    g_gate = FPKG_RESUME_IDLE;
    g_state = SYSTEM_STATE_WORKING;
    g_active = g_refusals = g_worker_error = 0;
    g_critical_next = g_fpkg_reboot_required = 0;
    g_next_result = FPKG_PATCH_SUCCESS_KEYED;
    monitor_for(500);
    CHECK(g_ready == KEYED && !g_monitor->gate_closed);
}

/* The console sleeps with one mount retained and wakes up. */
static void sleep_and_wake(void)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(0x1400);
    const uint64_t worker = WORKER_VA;
    CHECK(gate_request(FPKG_SUSPEND_PREPARE, 200) == FPKG_RESUME_READY);
    g_state = 300;
    monitor_for(500);
    CHECK(g_ready == CLOSED);
    /* As arm_resume_shadow and restore_resume_contexts leave it. */
    g_active = 1;
    g_monitor->resume_mount_count = 1;
    g_monitor->resume_mounts[0].original = MOUNT_VA;
    g_monitor->resume_mounts[0].worker_context = MOUNT_VA;
    memcpy(g_mount + profile->worker_offset, &worker, sizeof(worker));
    g_mount[profile->pending_offset] = 1;
    g_worker[0xe5] = 1;
    g_state = SYSTEM_STATE_WORKING;
    g_workers = g_accepted_lines = 0;
}

static void test_refused_on_wake(void)
{
    start_monitor();
    sleep_and_wake();
    int installs = g_installs;
    g_refusals = 1000;
    g_refusal_errno = EFAULT;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    CHECK(g_installs == installs + 1 && g_ready == CLOSED);
    /* The worker is awake again, so the package can be unmounted. */
    CHECK(g_workers == 1 && !g_monitor->resume_mount_count);
    /* Asked again about once a second, without another install. */
    g_enables = 0;
    monitor_for(10000);
    CHECK(g_enables >= 9 && g_enables <= 11 && g_ready == CLOSED);
    CHECK(g_installs == installs + 1 && !g_accepted_lines);
    g_refusals = 0;
    monitor_for(1200);
    CHECK(g_ready == KEYED && g_patch_installed && g_accepted_lines == 1);
    CHECK(!g_monitor->gate_closed &&
          g_monitor->patch_reuse == FPKG_PATCH_REUSE_VERIFIED);
    g_enables = 0;
    monitor_for(5000);
    CHECK(!g_enables && g_installs == installs + 1);

    /* Without the key hook the retry asks for plain readiness only. */
    start_monitor();
    sleep_and_wake();
    g_next_result = FPKG_PATCH_SUCCESS;
    g_refusals = 1;
    g_refusal_errno = EBUSY;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    monitor_for(1200);
    CHECK(g_ready == PLAIN && g_accepted_lines == 1);
}

static void test_refused_then_sleep(void)
{
    start_monitor();
    sleep_and_wake();
    g_refusals = 1000;
    g_refusal_errno = EFAULT;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    /* Sleep stays possible and ends the retries, awake or not. */
    g_active = 0;
    g_refusals = 0;
    CHECK(gate_request(FPKG_SUSPEND_PREPARE, 200) == FPKG_RESUME_READY);
    g_enables = 0;
    monitor_for(5000);
    CHECK(!g_enables && g_ready == CLOSED);
    g_state = 300;
    monitor_for(5000);
    g_state = SYSTEM_STATE_WORKING;
    monitor_for(5000);
    CHECK(!g_enables && g_ready == CLOSED);
    /* The next wake installs again. */
    int installs = g_installs;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_READY);
    CHECK(g_installs == installs + 1 && g_ready == KEYED);

    /* Leaving the awake state alone ends them too. */
    start_monitor();
    sleep_and_wake();
    g_refusals = 1000;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    g_refusals = 0;
    g_enables = 0;
    g_state = 300;
    monitor_for(5000);
    g_state = SYSTEM_STATE_WORKING;
    monitor_for(5000);
    CHECK(!g_enables && g_ready == CLOSED);
}

static void test_no_retry(void)
{
    /* The worker did not wake up: nothing more is tried before a reboot. */
    start_monitor();
    sleep_and_wake();
    g_refusals = 1;
    g_refusal_errno = EFAULT;
    g_worker_error = 1;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    g_enables = 0;
    monitor_for(5000);
    CHECK(!g_enables && g_monitor->early_resume_failed && g_ready == CLOSED);
    /* An uncertain A53 is not retried, and its workers stay parked. */
    start_monitor();
    sleep_and_wake();
    g_next_result = FPKG_PATCH_REBOOT_REQUIRED;
    g_enables = 0;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_FAILED);
    monitor_for(5000);
    CHECK(!g_enables && !g_workers && g_fpkg_reboot_required);
    CHECK(g_ready == CLOSED);
}

static void test_no_sleep(void)
{
    start_monitor();
    g_no_sleep_lines = 0;
    g_popup[0] = 0;
    for (uint64_t mounts = 0; mounts < 3; mounts++) {
        g_active = KSTUFF_FPKG_ACTIVE_NO_SLEEP | mounts;
        const int installs = g_installs;
        CHECK(gate_request(FPKG_SUSPEND_PREPARE, 200) == FPKG_RESUME_FAILED);
        CHECK(g_ready == CLOSED && (g_secflags & FPKG_SLEEP_SECURITY_FLAG));
        /* Apps resume as after any refused sleep, without a reinstall. */
        CHECK(gate_request(FPKG_RESUME_REQUEST, 1000) == FPKG_RESUME_READY);
        CHECK(g_ready == KEYED && g_installs == installs);
    }
    CHECK(g_no_sleep_lines == 1);
    CHECK(strstr(g_popup, "Rest mode is off until you reboot"));
    /* Set after the console prepared to sleep, it does not change the count. */
    start_monitor();
    sleep_and_wake();
    g_active |= KSTUFF_FPKG_ACTIVE_NO_SLEEP;
    CHECK(gate_request(FPKG_RESUME_REQUEST, WAKE_MS) == FPKG_RESUME_READY);
    CHECK(g_ready == KEYED && g_workers == 1);
}

int main(void)
{
    test_resume_contexts();
    fpkg_kekcall_target = (void *)kernel_call;
    /* Keyed only for the result that says so, and never left over. */
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0 && g_ready == KEYED);
    CHECK(run(FPKG_PATCH_SUCCESS, 0) == 0 && g_ready == PLAIN);
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0 && g_ready == KEYED);
    CHECK(run(FPKG_PATCH_FAILURE, 0) == -1 && g_ready == CLOSED);
    CHECK(!g_fpkg_reboot_required);

    /* Sleep withdraws both. A refused sleep brings back what was verified. */
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0 && g_ready == KEYED);
    int installs = g_installs;
    CHECK(fpkg_manager_suspend() == 0 && g_ready == CLOSED);
    CHECK(restore_fpkg_ready(1, 1) == 0 && g_ready == KEYED);
    CHECK(run(FPKG_PATCH_SUCCESS, 0) == 0 && g_ready == PLAIN);
    CHECK(fpkg_manager_suspend() == 0 && g_ready == CLOSED);
    CHECK(restore_fpkg_ready(1, 1) == 0 && g_ready == PLAIN);
    CHECK(g_installs == installs + 1);

    /* The console went to sleep during the install. */
    g_state_after_install = 300;
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 1 && g_ready == CLOSED);
    g_state_after_install = 0;
    g_state = SYSTEM_STATE_WORKING;
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == 0 && g_ready == KEYED);

    test_refused_readiness();
    test_popups();
    test_refused_on_wake();
    test_refused_then_sleep();
    test_no_retry();
    test_no_sleep();
    g_fpkg_reboot_required = 0;
    g_state = SYSTEM_STATE_WORKING;

    /* An uncertain A53 is not touched again before a reboot. */
    CHECK(run(FPKG_PATCH_REBOOT_REQUIRED, 0) == -1 && g_ready == CLOSED);
    CHECK(g_critical);
    installs = g_installs;
    CHECK(run(FPKG_PATCH_SUCCESS_KEYED, 0) == -1 && g_ready == CLOSED);
    CHECK(restore_fpkg_ready(1, 1) == -1 && g_ready == CLOSED);
    CHECK(g_installs == installs);
    g_fpkg_reboot_required = 0;
    CHECK(run(FPKG_PATCH_FAILURE, 1) == -1 && g_fpkg_reboot_required);

    puts("manager_test: passed");
    return 0;
}
