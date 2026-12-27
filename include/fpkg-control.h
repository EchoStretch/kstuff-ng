#ifndef KSTUFF_FPKG_CONTROL_H
#define KSTUFF_FPKG_CONTROL_H

#include <stdint.h>
#include "fpkg-keytab.h"

#define KSTUFF_FPKG_CONTROL_MAGIC       0x505052504c41494eULL
#define KSTUFF_FPKG_PROTOCOL_VERSION    9ULL
#define KSTUFF_FPKG_CONTROL_PATCH_READY 13ULL
#define KSTUFF_FPKG_CONTROL_QUERY_ACTIVE 14ULL
#define KSTUFF_FPKG_CONTROL_SHADOW_CONTEXT 16ULL
#define KSTUFF_FPKG_CONTROL_RESUME_WORKER 17ULL
#define KSTUFF_FPKG_CONTROL_READY_TOKEN 0x5050525245414459ULL
#define KSTUFF_FPKG_CONTROL_KEKCALL     0x700000027ULL
/* QUERY_ACTIVE: retained mounts in the low half.  NO_SLEEP stays set until
 * reboot once a failed mount left suspend callbacks on freed memory.  It is no
 * error, because everything but sleep has to go on working. */
#define KSTUFF_FPKG_ACTIVE_COUNT_MASK   0xffffffffULL
#define KSTUFF_FPKG_ACTIVE_NO_SLEEP     0x100000000ULL
/* One base-game mount plus up to 255 mounted DLC packages. */
#define KSTUFF_FPKG_RESUME_MAX_CONTEXTS 256U
#define KSTUFF_FPKG_RESUME_CONTEXT_SIZE 0x1a0U
/* PATCH_READY flags travel in R8; kekcall does not capture R10. */
#define KSTUFF_FPKG_READY_ENABLE          1ULL
#define KSTUFF_FPKG_READY_RESET_TRANSIENT 2ULL
/* Sent with ENABLE once the A53 key hook was installed and verified in this
 * pass. Without it, encrypted packages keep the native path, and ENABLE is
 * refused as long as one is mounted. */
#define KSTUFF_FPKG_READY_KEYED           4ULL

/* Handles verifyImage returns for kstuff's own mounts; the secure module never
 * issued them. A keyed XTS handle also names the package's key table entry. */
#define KSTUFF_FPKG_CMAC_HANDLE           (UINT32_MAX - 3U)
#define KSTUFF_FPKG_PLAINTEXT_XTS_HANDLE  (UINT32_MAX - 2U)
#define KSTUFF_FPKG_KEYED_XTS_HANDLE_0    0xffffffe0U

/* The key table entry an XTS handle names, or -1. */
static inline int kstuff_fpkg_keyed_entry(uint32_t xts_handle)
{
    uint32_t entry = KSTUFF_FPKG_KEYED_XTS_HANDLE_0 - xts_handle;
    return entry < FPKG_KEYTAB_ENTRIES ? (int)entry : -1;
}

/* Plaintext and keyed mounts alike have no key the native resume can bind. */
static inline int kstuff_fpkg_xts_handle_is_synthetic(uint32_t xts_handle)
{
    return xts_handle == KSTUFF_FPKG_PLAINTEXT_XTS_HANDLE
        || kstuff_fpkg_keyed_entry(xts_handle) >= 0;
}

#endif
