#pragma once
#include <stdint.h>
#include "shared_area.h"

/*
 * Life of an encrypted package's slot.  Every state but FREE owns the table
 * entry and the AES index pair of the same number.  Entries, pairs and FREE
 * change only while UELF holds "kms".
 */
enum {
    FPKG_KEYED_FREE,
    /* ARM wrote the entry; the kernel knows nothing of the package yet. */
    FPKG_KEYED_RESERVED,
    /* verifyImage returned the slot's handle. */
    FPKG_KEYED_VERIFIED,
    /* The XTS getter returned the index, but setup has not stored it in the ctx. */
    FPKG_KEYED_INDEXING,
    /* The a53io ctx holds the index: reads can use the entry at any time. */
    FPKG_KEYED_INDEXED,
    /* cleanup_a53io_pkg_keys took the index away; its syscall still runs. */
    FPKG_KEYED_QUIESCED,
    /* Nothing can read the entry any more; wiping it waits for "kms". */
    FPKG_KEYED_RETIRED,
};

/* kstuff_fpkg_keyed.refused */
enum {
    FPKG_KEYTAB_FAIL_GLOBALS = 1 << 0,   /* a buffer global was unreadable */
    FPKG_KEYTAB_FAIL_BUFFER = 1 << 1,    /* no page aligned kernel address */
    FPKG_KEYTAB_FAIL_BUS = 1 << 2,
    FPKG_KEYTAB_FAIL_PASID = 1 << 3,
    FPKG_KEYTAB_FAIL_MAP = 1 << 4,       /* no DMEM translation */
    FPKG_KEYTAB_FAIL_FOREIGN = 1 << 5,   /* bytes kstuff did not write */
    FPKG_KEYTAB_FAIL_GC_LOCK = 1 << 6,   /* a failed mount could not be cleaned up */
    FPKG_KEYTAB_FAIL_RING_SIZE = 1 << 7, /* the rings do not end where the table's range starts */
};

/* Whether BEGIN may claim an encrypted package at all. */
int fpkg_keyed_supported(void);
/* PATCH_READY; an error only while an encrypted package is mounted. */
int fpkg_keyed_set_ready(int keyed);
/* Mounts whose handles the kernel holds, as QUERY_ACTIVE counts them. */
uint64_t fpkg_keyed_count(void);

int fpkg_keyed_reserve(uint64_t td, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE]);
/* The slot this thread is mounting or unmounting, if it is in `state`. */
struct kstuff_fpkg_keyed_slot* fpkg_keyed_find(uint64_t td, uint64_t state);
int fpkg_keyed_advance(struct kstuff_fpkg_keyed_slot* slot, uint64_t from, uint64_t to);
uint32_t fpkg_keyed_handle(const struct kstuff_fpkg_keyed_slot* slot);
uint32_t fpkg_keyed_index(const struct kstuff_fpkg_keyed_slot* slot);
/* The slot whose index the ctx holds, or NULL. */
struct kstuff_fpkg_keyed_slot* fpkg_keyed_of_ctx(uint64_t ctx, uint32_t xts_index);

/* ShellCore's mount call returned: keeps a mounted package, releases the rest. */
void fpkg_keyed_finish_mount(uint64_t td);
/* cleanup_a53io_pkg_keys took the index out of the ctx. */
void fpkg_keyed_quiesce(uint64_t ctx, uint32_t xts_index, uint64_t td);
/* The thread's mount or unmount syscall is over.  Stock flushed the vnodes and
 * cleared the native key ids before cleanup gave up the index, so a wipe here
 * is never earlier than the point where stock drops a native package's key. */
void fpkg_keyed_finish_syscall(uint64_t td);
/* Drops mounts still in progress; the ones reads can use stay. */
void fpkg_keyed_reset_transient(void);

/* Whether all "ppfs_gc" locks are what the failed-mount hook needs (fpkg.c). */
int fpkg_p2_check_gc_locks(void);
/* "kms" as UELF's HELD owner (fpkg.c); waits briefly, 0 on success. */
int fpkg_p2_hold_kms(uint64_t* previous);
void fpkg_p2_release_kms(uint64_t previous);
