#include <errno.h>
#include <string.h>
#include "fpkg_keyed.h"
#include "fpkg-control.h"
#include "utils.h"
#include "klogk.h"

enum {
    /* The ring buffer's unused end starts one cache line before the table. */
    KEYTAB_RANGE_OFFSET = 0x199c0,
    KEYTAB_GAP = FPKG_KEYTAB_OFFSET - KEYTAB_RANGE_OFFSET,
    KEYTAB_RANGE_SIZE = KEYTAB_GAP + FPKG_KEYTAB_ENTRIES * FPKG_KEYTAB_ENTRY_SIZE,
    KEYTAB_BUFFER_ALIGN = 0x4000,
    /* "kms"+0x88 is the index bitmap (1 = free). */
    KMS_BITMAP = 0x88,
};
_Static_assert(KEYTAB_RANGE_OFFSET + KEYTAB_RANGE_SIZE == 0x1a000,
               "the table must end where the driver's header starts");
_Static_assert(!(FPKG_KEYTAB_FIRST_ID % 64) && 2 * FPKG_KEYTAB_ENTRIES <= 64
               && FPKG_KEYTAB_LAST_ID == FPKG_KEYTAB_FIRST_ID + 2 * (FPKG_KEYTAB_ENTRIES - 1),
               "all index pairs must share one bitmap qword");
_Static_assert(!(FPKG_KEYTAB_OFFSET % 64) && FPKG_KEYTAB_ENTRY_SIZE == 64,
               "an entry must be one cache line");

static uint64_t slot_state(const struct kstuff_fpkg_keyed_slot* slot)
{
    return __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
}

static int slot_in_use(const struct kstuff_fpkg_keyed_slot* slot)
{
    uint64_t state = slot_state(slot);
    return state != FPKG_KEYED_FREE && state != FPKG_KEYED_RETIRED;
}

static size_t slot_number(const struct kstuff_fpkg_keyed_slot* slot)
{
    return slot - shared_area.fpkg_keyed.slots;
}

int fpkg_keyed_advance(struct kstuff_fpkg_keyed_slot* slot, uint64_t from, uint64_t to)
{
    return __atomic_compare_exchange_n(&slot->state, &from, to, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

uint32_t fpkg_keyed_handle(const struct kstuff_fpkg_keyed_slot* slot)
{
    return KSTUFF_FPKG_KEYED_XTS_HANDLE_0 - slot_number(slot);
}

uint32_t fpkg_keyed_index(const struct kstuff_fpkg_keyed_slot* slot)
{
    return FPKG_KEYTAB_FIRST_ID + 2 * slot_number(slot);
}

struct kstuff_fpkg_keyed_slot* fpkg_keyed_find(uint64_t td, uint64_t state)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(slot_state(slot) == state
        && __atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            return slot;
    }
    return NULL;
}

struct kstuff_fpkg_keyed_slot* fpkg_keyed_of_ctx(uint64_t ctx, uint32_t xts_index)
{
    uint32_t offset = xts_index - FPKG_KEYTAB_FIRST_ID;
    if((offset & 1) || offset / 2 >= FPKG_KEYTAB_ENTRIES)
        return NULL;
    struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[offset / 2];
    return slot_state(slot) == FPKG_KEYED_INDEXED
        && __atomic_load_n(&slot->ctx, __ATOMIC_ACQUIRE) == ctx ? slot : NULL;
}

uint64_t fpkg_keyed_count(void)
{
    uint64_t count = 0;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        uint64_t state = slot_state(&shared_area.fpkg_keyed.slots[i]);
        count += state >= FPKG_KEYED_VERIFIED && state <= FPKG_KEYED_INDEXED;
    }
    return count;
}

/* Finds the table through the driver's own globals, so a different buffer is noticed on every use. */
static uint64_t map_table(uint8_t** range)
{
    const uint64_t kdata = __atomic_load_n(&shared_area.fpkg_keyed.kdata, __ATOMIC_ACQUIRE);
    uint64_t buffer, bus, ring_size, pa, limit;
    uint32_t pasid;
    if(!kdata
    || copy_u64_from_kernel(&buffer, kdata + FPKG_KEYTAB_KDATA_BUFFER_VA)
    || copy_u64_from_kernel(&bus, kdata + FPKG_KEYTAB_KDATA_BUFFER_BUS)
    || copy_u64_from_kernel(&ring_size, kdata + FPKG_KEYTAB_KDATA_RING_SIZE)
    || copy_u32_from_kernel(&pasid, kdata + FPKG_KEYTAB_KDATA_PASID))
        return FPKG_KEYTAB_FAIL_GLOBALS;
    uint64_t failure = 0;
    if((buffer >> 48) != 0xffff || (buffer & (KEYTAB_BUFFER_ALIGN - 1)))
        failure |= FPKG_KEYTAB_FAIL_BUFFER;
    if(bus != FPKG_KEYTAB_A53_BASE_LOW)
        failure |= FPKG_KEYTAB_FAIL_BUS;
    if(pasid != FPKG_KEYTAB_PASID)
        failure |= FPKG_KEYTAB_FAIL_PASID;
    // A longer ring that is still idle is all zeros, so check_table() alone would take it for free space.
    if(ring_size != KEYTAB_RANGE_OFFSET)
        failure |= FPKG_KEYTAB_FAIL_RING_SIZE;
    if(failure)
        return failure;
    if(!virt2phys(buffer + KEYTAB_RANGE_OFFSET, &pa, &limit)
    || limit - pa < KEYTAB_RANGE_SIZE
    || !uelf_dmem_range_valid(pa, KEYTAB_RANGE_SIZE))
        return FPKG_KEYTAB_FAIL_MAP;
    *range = (uint8_t*)DMEM + pa;
    return 0;
}

static int is_zero(const uint8_t* p, size_t size)
{
    uint8_t any = 0;
    for(size_t i = 0; i < size; i++)
        any |= p[i];
    return !any;
}

static uint8_t* table_entry(uint8_t* range, size_t i)
{
    return range + KEYTAB_GAP + i * FPKG_KEYTAB_ENTRY_SIZE;
}

/* The engine reads the entry by DMA as soon as the index is out, so it must have left the cache before. */
static void write_entry(uint8_t* to, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE])
{
    memcpy(to, entry, FPKG_KEYTAB_ENTRY_SIZE);
    asm volatile("clflush %0\n\tmfence" : "+m"(*(uint8_t (*)[FPKG_KEYTAB_ENTRY_SIZE])to) :: "memory");
}

/* With "kms" held.  `restore` accepts lost entries of used slots (rest mode) and writes them again. */
static uint64_t check_table(uint8_t** range, int restore)
{
    uint64_t failure = map_table(range);
    if(failure)
        return failure;
    if(!is_zero(*range, KEYTAB_GAP))
        return FPKG_KEYTAB_FAIL_FOREIGN;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        const struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        const uint8_t* entry = table_entry(*range, i);
        if(slot_state(slot) == FPKG_KEYED_FREE
         ? !is_zero(entry, FPKG_KEYTAB_ENTRY_SIZE)
         : !restore && memcmp(entry, slot->entry, FPKG_KEYTAB_ENTRY_SIZE))
            return FPKG_KEYTAB_FAIL_FOREIGN;
    }
    if(restore)
    {
        for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
        {
            const struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
            if(slot_state(slot) != FPKG_KEYED_FREE)
                write_entry(table_entry(*range, i), slot->entry);
        }
    }
    return 0;
}

static void refuse(uint64_t failure)
{
    if(!__atomic_fetch_or(&shared_area.fpkg_keyed.refused, failure, __ATOMIC_ACQ_REL))
        KLOGK(KLOGK_URGENT, "P2 keyed table check failed 0x%lx; encrypted FPKGs off until reboot", failure);
}

static uint64_t* map_pair_bitmap(void)
{
    uint64_t lock = __atomic_load_n(&shared_area.gp_probe.idx_lock, __ATOMIC_ACQUIRE);
    uint64_t pa, limit;
    if(!lock
    || !virt2phys(lock + KMS_BITMAP + FPKG_KEYTAB_FIRST_ID / 64 * 8, &pa, &limit)
    || limit - pa < 8)
        return NULL;
    return (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
}

static uint64_t pair_mask(size_t i)
{
    return 3ull << (2 * i);
}

/* With "kms" held, so it returns the freed slots for log_released() instead of
 * logging.  Wipes before it frees, so nobody owns a pair whose entry has a key. */
static uint64_t reap_retired(void)
{
    uint64_t released = 0;
    uint8_t* range = NULL;
    uint64_t* bitmap = NULL;
    static const uint8_t zeros[FPKG_KEYTAB_ENTRY_SIZE];
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(slot_state(slot) != FPKG_KEYED_RETIRED)
            continue;
        if(!range && (map_table(&range) || !(bitmap = map_pair_bitmap())))
            return released;
        write_entry(table_entry(range, i), zeros);
        memset(slot->entry, 0, sizeof(slot->entry));
        slot->ctx = 0;
        __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
        if(!slot->keep_pair)
            __atomic_fetch_or(bitmap, pair_mask(i), __ATOMIC_SEQ_CST);
        __atomic_store_n(&slot->state, FPKG_KEYED_FREE, __ATOMIC_RELEASE);
        released |= 1ull << i;
    }
    return released;
}

static void log_released(uint64_t slots)
{
    if(slots)
        KLOGK(KLOGK_ROUTINE, "P2 keyed release slots=0x%lx", slots);
}

/* A busy "kms" only delays the wipe to the next reserve or release. */
static void reap(void)
{
    uint64_t previous;
    if(fpkg_p2_hold_kms(&previous))
        return;
    uint64_t released = reap_retired();
    fpkg_p2_release_kms(previous);
    log_released(released);
}

int fpkg_keyed_supported(void)
{
    return FPKG_KEYTAB_FIRMWARE_SUPPORTED(FWVER)
        && __atomic_load_n(&shared_area.fpkg_keyed.kdata, __ATOMIC_ACQUIRE)
        && __atomic_load_n(&shared_area.fpkg_keyed.ready, __ATOMIC_ACQUIRE)
        && !__atomic_load_n(&shared_area.fpkg_keyed.refused, __ATOMIC_ACQUIRE)
        && __atomic_load_n(&shared_area.gp_probe.idx_lock, __ATOMIC_ACQUIRE);
}

int fpkg_keyed_set_ready(int keyed)
{
    int in_use = 0;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
        in_use |= slot_in_use(&shared_area.fpkg_keyed.slots[i]);
    __atomic_store_n(&shared_area.fpkg_keyed.ready, 0, __ATOMIC_RELEASE);
    if(!keyed || !__atomic_load_n(&shared_area.fpkg_keyed.kdata, __ATOMIC_ACQUIRE))
        return in_use ? EBUSY : 0;
    if(__atomic_load_n(&shared_area.fpkg_keyed.refused, __ATOMIC_ACQUIRE))
        return in_use ? EFAULT : 0;
    // Looked at before any package is claimed: without these locks, a mount that fails late never returns.
    if(!in_use && !fpkg_p2_check_gc_locks())
    {
        refuse(FPKG_KEYTAB_FAIL_GC_LOCK);
        return 0;
    }

    uint64_t previous;
    if(!fpkg_p2_hold_kms(&previous))
    {
        uint8_t* range;
        uint64_t released = reap_retired();
        uint64_t failure = check_table(&range, in_use);
        fpkg_p2_release_kms(previous);
        log_released(released);
        if(failure)
        {
            refuse(failure);
            return in_use ? EFAULT : 0;
        }
    }
    else if(in_use)
        return EBUSY;
    // With nothing mounted, a busy "kms" is harmless: every reserve checks the table again.
    __atomic_store_n(&shared_area.fpkg_keyed.ready, 1, __ATOMIC_RELEASE);
    return 0;
}

static void retire(struct kstuff_fpkg_keyed_slot* slot, uint64_t from)
{
    // setup's own error path put the index, and nothing shows whether stock freed it: better lose
    // the pair until reboot. Published before RETIRED so a reaper on another cpu cannot observe the
    // retired slot with keep_pair still clear and hand the pair back to the allocator.
    if(from == FPKG_KEYED_INDEXING)
        slot->keep_pair = 1;
    if(!fpkg_keyed_advance(slot, from, FPKG_KEYED_RETIRED))
    {
        // Refused retire does not pin the pair.
        if(from == FPKG_KEYED_INDEXING)
            slot->keep_pair = 0;
        return;
    }
    if(from == FPKG_KEYED_VERIFIED || from == FPKG_KEYED_INDEXING)
    {
        /*
         * Before it asks for the ids, setup registers suspend callbacks for the
         * ctx.  Without an index, cleanup frees the ctx but not those.  Whether
         * setup had begun is not visible here, so every such failure counts.
         */
        if(!__atomic_exchange_n(&shared_area.fpkg_keyed.no_sleep, 1, __ATOMIC_ACQ_REL))
            KLOGK(KLOGK_URGENT, "P2 keyed mount failed before its ids were set; rest mode is off until reboot");
    }
    reap();
}

int fpkg_keyed_reserve(uint64_t td, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE])
{
    // An earlier mount call of this thread that never reached its CLEAR.
    fpkg_keyed_finish_mount(td);

    uint64_t previous;
    if(fpkg_p2_hold_kms(&previous))
        return EBUSY;
    uint64_t released = reap_retired();
    uint8_t* range;
    uint64_t* bitmap = map_pair_bitmap();
    uint64_t failure = check_table(&range, 0);
    int error = failure || !bitmap ? ENXIO : ENOSPC;
    size_t reserved = 0;
    for(size_t i = 0; error == ENOSPC && i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        const uint64_t mask = pair_mask(i);
        // A pair with a taken bit belongs to the system.
        if(slot_state(slot) != FPKG_KEYED_FREE
        || (__atomic_load_n(bitmap, __ATOMIC_ACQUIRE) & mask) != mask)
            continue;
        __atomic_fetch_and(bitmap, ~mask, __ATOMIC_SEQ_CST);
        memcpy(slot->entry, entry, sizeof(slot->entry));
        write_entry(table_entry(range, i), entry);
        slot->ctx = 0;
        slot->keep_pair = 0;
        __atomic_store_n(&slot->td, td, __ATOMIC_RELEASE);
        __atomic_store_n(&slot->state, FPKG_KEYED_RESERVED, __ATOMIC_RELEASE);
        reserved = i;
        error = 0;
    }
    fpkg_p2_release_kms(previous);
    log_released(released);
    if(failure)
        refuse(failure);
    if(error)
        KLOGK(KLOGK_URGENT, "P2 keyed reserve failed error=%d", error);
    else
        KLOGK(KLOGK_ROUTINE, "P2 keyed reserve slot=%lu td=%lx", reserved, td);
    return error;
}

void fpkg_keyed_finish_mount(uint64_t td)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t state = slot_state(slot);
        if(state == FPKG_KEYED_INDEXED)
            __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
        else if(state >= FPKG_KEYED_RESERVED && state <= FPKG_KEYED_INDEXING)
            retire(slot, state);
    }
}

void fpkg_keyed_quiesce(uint64_t ctx, uint32_t xts_index, uint64_t td)
{
    struct kstuff_fpkg_keyed_slot* slot = fpkg_keyed_of_ctx(ctx, xts_index);
    if(!slot)
        return;
    // Stock's puts have just run.  They free nothing as long as ClearKeyId fails for an index without a key; a free bit means they did.
    const uint64_t* bitmap = map_pair_bitmap();
    if(!bitmap || (__atomic_load_n(bitmap, __ATOMIC_ACQUIRE) & pair_mask(slot_number(slot))))
        slot->keep_pair = 1;
    __atomic_store_n(&slot->td, td, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->state, FPKG_KEYED_QUIESCED, __ATOMIC_RELEASE);
}

void fpkg_keyed_finish_syscall(uint64_t td)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(slot_state(slot) == FPKG_KEYED_QUIESCED
        && __atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            retire(slot, FPKG_KEYED_QUIESCED);
    }
}

void fpkg_keyed_reset_transient(void)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        retire(slot, FPKG_KEYED_RESERVED);
        retire(slot, FPKG_KEYED_VERIFIED);
    }
}
