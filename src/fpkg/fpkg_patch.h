#ifndef A53_FPKG_PATCH_H
#define A53_FPKG_PATCH_H

#include <stdint.h>

enum fpkg_patch_action {
    FPKG_PATCH_STATUS = 0,
    FPKG_PATCH_INSTALL,
    FPKG_PATCH_UNINSTALL,
    FPKG_PATCH_MODE_NATIVE,
    FPKG_PATCH_MODE_PLAINTEXT_NOAUTH,
};

enum fpkg_patch_result {
    /* Success, and the key hook for encrypted FPKGs was verified as well. */
    FPKG_PATCH_SUCCESS_KEYED = 1,
    FPKG_PATCH_SUCCESS = 0,
    FPKG_PATCH_FAILURE = -1,
    /* A53 mutation or cross-core cache publication may be unconfirmed. */
    FPKG_PATCH_REBOOT_REQUIRED = -2,
    /* From run_bootstrap: no worker was started, but the A53 left a request
     * unanswered, so it may have hung. */
    FPKG_PATCH_NO_REPLY = -3,
};

enum fpkg_target_type {
    FPKG_TARGET_ANY = 0,
    FPKG_TARGET_RETAIL,
    FPKG_TARGET_TESTKIT,
    FPKG_TARGET_DEVKIT,
};

#define FPKG_BOOTSTRAP_RECORD_COUNT 74U
struct fpkg_bootstrap_record {
    uint64_t address; /* Fixed IO-regime VA, translated by the A53 worker. */
    uint32_t expected;
    uint32_t replacement;
};

struct fpkg_bootstrap_result {
    uint32_t status, index, verified;
    uint32_t restored, publications;
};

enum fpkg_publish_phase {
    FPKG_PUBLISH_CAVES = 1,
    FPKG_PUBLISH_INTERNAL_HOOKS,
    FPKG_PUBLISH_PUBLIC_HOOKS,
    FPKG_PUBLISH_PUBLIC_RESTORE,
    FPKG_PUBLISH_INTERNAL_RESTORE,
};

/*
 * The FPKG patcher deliberately knows nothing about the PS5 kernel API or the
 * DECI5S packet format.  A frontend supplies the transport operations
 * below. Scalar read returns the exact transferred-byte count; scalar write,
 * read_many, write_many_read_many and write_pair_read_pair return zero on
 * success. The batched callbacks are optional accelerators. The current FPKG
 * state machine submits at most ten write/readback items (twenty ordered
 * SDBGP commands) per write_many_read_many call.
 */
struct fpkg_patch_transport {
    void *context;

    int (*read)(void *context, uint64_t pa, void *dst, uint32_t size);
    int (*write)(void *context, uint64_t pa, const void *src,
                 uint32_t size);
    int (*read_many)(void *context, const uint64_t *addresses,
                     const uint32_t *sizes, void *const *destinations,
                     uint32_t count);
    int (*write_many_read_many)(void *context, const uint64_t *addresses,
                                const void *const *sources,
                                const uint32_t *sizes,
                                void *const *destinations, uint32_t count);
    /* Compatibility accelerator for frontends that only support two items. */
    int (*write_pair_read_pair)(void *context,
                                uint64_t pa0, const void *src0,
                                uint32_t size0, void *readback0,
                                uint64_t pa1, const void *src1,
                                uint32_t size1, void *readback1);

    /* One-shot A53 install using fixed IO-regime VAs.
     * Records are ordered legacy guards, caves, internal, public. A53 checks
     * hook state locally; cave expectations are unused. Return
     * FPKG_PATCH_REBOOT_REQUIRED if a failed attempt may have mutated A53. */
    int (*install_bootstrap)(void *context,
                             const struct fpkg_bootstrap_record *records,
                             uint32_t count);
    int bootstrap_write_backend;
    /* The same for one run of any record plan. If the worker stopped, `result`
     * says where, and the caller reports it. FPKG_PATCH_FAILURE means that no
     * worker was started. Required on firmware with a key hook.
     * An optional run passes `has_time`: a backend that can take too long asks
     * it before each long step, and gives up while nothing has changed. */
    int (*run_bootstrap)(void *context,
                         const struct fpkg_bootstrap_record *records,
                         uint32_t count, struct fpkg_bootstrap_result *result,
                         int (*has_time)(uint32_t ms));
    /* Whether `ms` are left for optional work. NULL if nobody is waiting. */
    int (*has_time)(uint32_t ms);
    /* The same once the key hook was found in place. Then giving up leaves all
     * FPKGs off, because the normal patch cannot be verified either. */
    int (*has_time_present)(uint32_t ms);

    /* Optional cross-core instruction publication barrier. The supplied
     * word has already been written and read back; a transport may rewrite
     * it idempotently through every execution lane to force each core through
     * its stock cache-maintenance path. */
    int (*publish_code)(void *context, enum fpkg_publish_phase phase,
                        uint64_t pa, uint32_t expected);

    /* One complete, newline-free message per call. */
    void (*log)(void *context, const char *message);
    /* Critical messages must reach both the log and a user notification. */
    void (*critical)(void *context, const char *message);

    uint64_t (*transaction_count)(void *context);
    uint64_t (*transport_open_count)(void *context);
    uint64_t (*elapsed_ticks)(void *context);

    int fast_mode;
    int batch_enabled;
    int mixed_io_enabled;
    /* Suppress progress/state messages while retaining errors and criticals. */
    int quiet_mode;
    /* Zero keeps the proven pair adapter; otherwise cap grouped mutations. */
    uint32_t grouped_write_limit;
};


/* Physical address of the PSP-populated A53 runtime layout. */
#define FPKG_PATCH_LAYOUT_PA 0x887F0000ULL

int fpkg_patch_firmware_supported(uint32_t firmware);
int fpkg_patch_target_supported(uint32_t firmware,
                               enum fpkg_target_type target);
enum fpkg_target_type fpkg_patch_parse_target(const char *version);
const char *fpkg_patch_target_name(enum fpkg_target_type target);
int fpkg_patch_run_target(const struct fpkg_patch_transport *transport,
                         uint32_t firmware, enum fpkg_target_type target,
                         enum fpkg_patch_action action,
                         int idle_acknowledged);

#endif
