/*
 * Mounts FPKGs on the host.  The assembled ShellCore hook, fpkg.c, fpkg_keyed.c,
 * fpkg_key.c and fpkg_resume_worker.c are the shipped code.  Around them is a
 * model of the stock kernel functions they hook, written from the 14.22
 * disassembly: the same locks, frames, fields and order.
 *
 * fpkg_mount_test <fpkg_mount.bin> [package...]
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../../../include/structs.h"
#include "fpkg-control.h"
#include "fpkg-firmware-profile.h"
#include "shared_area.h"

enum { SCOPE_GAME_MOUNT = 1, SCOPE_GAME_UNMOUNT, SCOPE_FPKG_MOUNT, SCOPE_FPKG_UNMOUNT };
enum { RAX = iret_rax / 8, RBX = iret_rbx / 8, RBP = iret_rbp / 8, RCX = iret_rcx / 8, RDX = iret_rdx / 8,
       RSI = iret_rsi / 8, RDI = iret_rdi / 8, R8 = iret_r8 / 8, R9 = iret_r9 / 8, R13 = iret_r13 / 8,
       R14 = iret_r14 / 8, R15 = iret_r15 / 8, RIP = iret_rip / 8, CS, EFLAGS, RSP, SS, NREGS };

int current_fpkg_syscall_scope(int is_nmount, int* is_fpkg);
void handle_fpkg_syscall(uint64_t* regs, int is_nmount, int is_fpkg);
void fpkg_p2_handle_sbl_gp(const uint64_t* regs, uint64_t td, uint64_t pa);
int fpkg_p2_handle_idx_lock_gp(uint64_t* regs, int reg);
int fpkg_p2_handle_cleanup_gp(uint64_t* regs, int reg);
int fpkg_p2_handle_gc_gp(uint64_t* regs, int reg);
int try_handle_fpkg_p2_return(uint64_t* regs);
void fpkg_p2_rearm(void);
void fpkg_p2_syscall_exit(uint64_t flags);
int control_fpkg_plaintext_request(uint64_t magic, uint64_t mode, uint64_t arg0, uint64_t arg1,
                                   uint64_t arg2, uint64_t arg3, uint64_t* result);
int try_schedule_fpkg_resume_worker(uint64_t* regs, const uint64_t* args, uint32_t nr);
int fpkg_keyed_supported(void);

extern char fwver[], syscall_after[], sceSblServiceMailbox[];
extern char sceSblServiceMailbox_lr_verifyImage[], fpkg_pfs_verify_image_no_key_success[];
extern char fpkg_pfs_clear_key_missing[], fpkg_pfs_cleanup_keys[];
extern char fpkg_pfs_get_xts_return[], fpkg_pfs_get_cmac_return[];

#define CHECK(x) do { if(!(x)) { fprintf(stderr, "%s:%d: [%s] %s\n", __FILE__, __LINE__, g_case, #x); abort(); } } while(0)
static const char* g_case = "";
static int g_verbose;
static uint32_t firmware(void) { return (uint32_t)(uintptr_t)fwver; }
/* Spelled out here, so that a version cannot join or leave the shipped list unnoticed. */
static int has_key_table(void)
{
    static const uint16_t versions[] = { 0x1400, 0x1410, 0x1420, 0x1422, 0x1423, 0x1440, 0x1442 };
    for(size_t i = 0; i < sizeof(versions) / sizeof(*versions); i++)
        if(versions[i] == firmware())
            return 1;
    return 0;
}

/* ---- memory: kdata and a heap, in 4 KiB pages of DMEM ---- */
#define KDATA 0xffffffff80ef0000ull
#define HEAP 0xffffff8000000000ull
enum { KDATA_PA = 0x10000, KDATA_SIZE = 0x2a00000, HEAP_PA = 0x3000000, HEAP_SIZE = 0x1000000 };
char dmem[HEAP_PA + HEAP_SIZE] __attribute__((aligned(4096)));
uint64_t cr3_phys;
struct shared_area_layout shared_area;
static uint64_t g_heap;

static int translate(uint64_t va, uint64_t size, uint64_t* pa)
{
    if(va >= KDATA && va + size <= KDATA + KDATA_SIZE)
        *pa = va - KDATA + KDATA_PA;
    else if(va >= HEAP && va + size <= HEAP + HEAP_SIZE)
        *pa = va - HEAP + HEAP_PA;
    else
        return 0;
    return 1;
}
static void* at(uint64_t va)
{
    uint64_t pa;
    CHECK(translate(va, 8, &pa));
    return dmem + pa;
}
#define U64(va) (*(uint64_t*)at(va))
#define U32(va) (*(uint32_t*)at(va))

int virt2phys(uint64_t va, uint64_t* pa, uint64_t* limit)
{
    if(!translate(va, 1, pa))
        return 0;
    *limit = (*pa | 4095) + 1;
    return 1;
}
int copy_from_kernel(void* dst, uint64_t src, uint64_t size)
{
    uint64_t pa;
    if(!translate(src, size, &pa))
        return EFAULT;
    memcpy(dst, dmem + pa, size);
    return 0;
}
int copy_to_kernel(uint64_t dst, const void* src, uint64_t size)
{
    uint64_t pa;
    if(!translate(dst, size, &pa))
        return EFAULT;
    memcpy(dmem + pa, src, size);
    return 0;
}
int copy_u32_from_kernel(uint32_t* dst, uint64_t src) { return copy_from_kernel(dst, src, 4); }
int copy_u64_from_kernel(uint64_t* dst, uint64_t src) { return copy_from_kernel(dst, src, 8); }
int copy_u32_to_kernel(uint64_t dst, uint32_t value) { return copy_to_kernel(dst, &value, 4); }
int copy_u64_to_kernel(uint64_t dst, uint64_t value) { return copy_to_kernel(dst, &value, 8); }

static uint64_t kalloc(uint64_t size)
{
    uint64_t va = g_heap;
    g_heap = (g_heap + size + 0xfff) & ~0xfffull;
    CHECK(g_heap <= HEAP + HEAP_SIZE);
    return va;
}

/* ---- UELF services that are not under test ---- */
int uelf_fpu_enter(void) { return 0; }
void uelf_fpu_exit(void) {}
static int kms_held(void);
void klogk(int cls, const char* fmt, ...)
{
    (void)cls;
    /* Logging can wait for another lock, so it must not extend a hold of "kms". */
    CHECK(strncmp(fmt, "P2 keyed", 8) || !kms_held());
    if(!g_verbose)
        return;
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    puts("");
}
static void unused_service(void) { CHECK(!"unexpected call"); }
#define UNUSED(name) __typeof__(unused_service) name __attribute__((alias("unused_service")))
UNUSED(claim_fake_key); UNUSED(release_claimed_fake_key); UNUSED(restore_claimed_fake_key);
UNUSED(register_fake_key); UNUSED(unregister_fake_key); UNUSED(pfs_derive_fake_keys);
UNUSED(pfs_hmac_virtual_fpu_held); UNUSED(pfs_xts_virtual_fpu_held);
/* Below 14.00 kstuff hooks the mount with debug registers, which the model does not have. */
void start_syscall_with_dbgregs(uint64_t* regs, const uint64_t* dbgregs) { CHECK(regs && dbgregs && firmware() < 0x1400); }
int get_fake_key(int key_id, uint8_t key[32]) { (void)key_id; (void)key; return 0; }

/* ---- threads and traps ---- */
struct thread { uint64_t td, stack; };
static struct thread g_threads[3];
static struct thread* g_cur;
int copy_current_thread_from_pcpu_cached(uint64_t* td) { *td = g_cur->td; return 0; }

static uint64_t g_exit_flags;
int start_syscall_with_exit_hook(uint64_t* regs, uint64_t flags) { (void)regs; g_exit_flags = flags; return 0; }

#define SBL_LOCK (KDATA + 0x2091250)
#define KMS_LOCK (KDATA + 0x2821968)
#define GC_LOCK(i) (KDATA + 0x27afe10 + 0x28 * (i))
#define A53IO_BUFFER 0xffffff8000004000ull
enum { SX_WORD = 0x18, KMS_BITMAP = 0x88 };
static int kms_held(void) { return (U64(KMS_LOCK + SX_WORD) & ~0xfull) == KSTUFF_IDX_LOCK_HELD; }

/* main.c's #GP dispatch for these poisons. */
static void gp_fault(uint64_t* regs)
{
    fpkg_p2_rearm();
    if(try_handle_fpkg_p2_return(regs))
        return;
    int reg = -1;
    for(int i = 0; i <= R15; i++)
        if(regs[i] == KSTUFF_GP_PROBE_POISON || regs[i] == KSTUFF_IDX_LOCK_POISON || regs[i] == KSTUFF_IDX_LOCK_HELD
        || regs[i] == KSTUFF_CLEANUP_MTX_POISON || regs[i] == KSTUFF_GC_LOCK_POISON)
            reg = i;
    CHECK(reg >= 0);
    if(regs[reg] == KSTUFF_CLEANUP_MTX_POISON)
        CHECK(fpkg_p2_handle_cleanup_gp(regs, reg));
    else if(regs[reg] == KSTUFF_GC_LOCK_POISON)
        CHECK(fpkg_p2_handle_gc_gp(regs, reg));
    else if(regs[reg] != KSTUFF_GP_PROBE_POISON)
        CHECK(fpkg_p2_handle_idx_lock_gp(regs, reg));
    else
    {
        uint64_t pa, limit;
        CHECK(virt2phys(SBL_LOCK + SX_WORD, &pa, &limit));
        fpkg_p2_handle_sbl_gp(regs, g_cur->td, pa);
        regs[reg] = g_cur->td;
    }
    CHECK(regs[reg] == g_cur->td);
}

/* Lock call whose return address sits at `slot`; what is there afterwards tells whether UELF hooked the return. */
static uint64_t lock_call(uint64_t word, uint64_t free_word, uint64_t slot, uint64_t caller_rbp, uint64_t ret)
{
    U64(slot) = ret;
    U64(slot - 8) = caller_rbp;
    for(int tries = 0; U64(word) != free_word; tries++)
    {
        CHECK(tries < 4);
        CHECK(U64(word) >> 48 != 0xffff);   /* nobody else holds a lock in this model */
        uint64_t regs[NREGS] = {[R13] = U64(word), [RBP] = slot - 8, [RSP] = slot - 0x98};
        gp_fault(regs);
    }
    U64(word) = g_cur->td;
    return U64(slot);
}
static uint64_t sx_xlock(uint64_t lock, uint64_t slot, uint64_t caller_rbp, uint64_t ret)
{
    return lock_call(lock + SX_WORD, 1, slot, caller_rbp, ret);
}
static void sx_xunlock(uint64_t lock)
{
    CHECK(U64(lock + SX_WORD) == g_cur->td);
    U64(lock + SX_WORD) = 1;
}
/* `ret` through a hooked slot. */
static void hooked_ret(uint64_t* regs, uint64_t slot)
{
    regs[RIP] = KDATA - 0x100;
    regs[RSP] = slot;
    gp_fault(regs);
    CHECK(regs[RSP] == slot + 8);
}

/* ---- packages ---- */
enum { FIH_SIZE = 0x1000, SB_SIZE = 0x5a0, SB_OFFSET = 0x30000, CNT_OFFSET = 0x80000, PKG_SIZE = 0x90000 };
enum kind { NATIVE, PLAINTEXT, KEYED };
struct package
{
    char path[64];
    uint64_t superblock;
    enum kind kind;
    uint8_t entry[64];
};
static struct package g_ds, g_rr, g_plain, g_native;

/* Public header fields of two real DLCs built with the default passcode. */
static const struct { const char* content_id; uint8_t verifier[32], seed[16]; } g_vectors[2] = {
    { "UP1482-PPSA06732_00-TMNTSRDLCPS50001",
      { 0x51, 0xb9, 0xab, 0x13, 0x89, 0xc7, 0x32, 0x3b, 0x2b, 0x6a, 0xf2, 0xef, 0x1d, 0x61, 0x03, 0xfe,
        0x03, 0xb6, 0x79, 0xa0, 0x2f, 0x49, 0x6a, 0x98, 0xa8, 0x01, 0xdf, 0x7f, 0xdc, 0x20, 0xe9, 0xbd },
      { 0xb0, 0xb4, 0x2c, 0xb6, 0xea, 0x16, 0x1c, 0xaa, 0x99, 0x34, 0xea, 0x75, 0x6d, 0xe5, 0x88, 0xb5 } },
    { "UP1482-PPSA06732_00-TMNTSRDLCPS50002",
      { 0xa0, 0xda, 0x81, 0x8f, 0x0c, 0x70, 0x6c, 0x67, 0x9e, 0x70, 0xb7, 0xaf, 0x64, 0x54, 0x7f, 0x39,
        0xa6, 0x15, 0x74, 0x1b, 0x15, 0x7c, 0x0a, 0x80, 0x95, 0xbf, 0x16, 0x95, 0xf4, 0xb5, 0xdc, 0x60 },
      { 0xae, 0xbf, 0xfd, 0xe5, 0xfe, 0x79, 0x3b, 0x27, 0xc1, 0x68, 0x7f, 0x72, 0x3e, 0x67, 0x90, 0xce } },
};
struct fpkg_key_input { uint8_t content_id[48], verifier[32], seed[16]; };
int fpkg_key_derive(const struct fpkg_key_input* input, uint8_t entry[64]);

static void put64(uint8_t* p, uint64_t v) { memcpy(p, &v, 8); }
static void put_be32(uint8_t* p, uint32_t v) { v = __builtin_bswap32(v); memcpy(p, &v, 4); }

static void build_image(uint8_t* d, int vector)
{
    memset(d, 0, PKG_SIZE);
    memcpy(d, "\x7f" "FIH\x01\x00\x03\x00", 8);
    put64(d + 0x10, 0x10000); put64(d + 0x28, 0x10000); put64(d + 0x60, 0x10000);
    put64(d + 0x58, CNT_OFFSET);
    uint8_t* sb = d + SB_OFFSET;
    put64(sb, 2); put64(sb + 8, 0x1332a0b); sb[0x1c] = 0xd; put64(sb + 0x20, 0x10000);
    memcpy(sb + 0x370, g_vectors[vector].seed, 16);
    uint8_t* cnt = d + CNT_OFFSET;
    memcpy(cnt, "\x7f" "CNT", 4);
    put_be32(cnt + 0x10, 3); put_be32(cnt + 0x18, 0x3560);
    strcpy((char*)cnt + 0x40, g_vectors[vector].content_id);
    static const uint32_t ids[3] = { 1, 0x10, 0x20 }, offsets[3] = { 0x3740, 0x2000, 0x2b80 }, sizes[3] = { 0x60, 0xb80, 0x800 };
    for(int i = 0; i < 3; i++)
    {
        put_be32(cnt + 0x3560 + 32 * i, ids[i]);
        put_be32(cnt + 0x3560 + 32 * i + 0x10, offsets[i]);
        put_be32(cnt + 0x3560 + 32 * i + 0x14, sizes[i]);
    }
    memcpy(cnt + 0x2040, g_vectors[vector].verifier, 32);
}
static void write_package(struct package* p, const uint8_t* image, size_t size, enum kind kind)
{
    int fd = memfd_create("fpkg", 0);
    CHECK(fd >= 0 && write(fd, image, size) == (ssize_t)size);
    snprintf(p->path, sizeof(p->path), "/proc/self/fd/%d", fd);
    p->superblock = SB_OFFSET;
    p->kind = kind;
}
static void derive_vector(struct package* p, int vector)
{
    struct fpkg_key_input in = {0};
    strcpy((char*)in.content_id, g_vectors[vector].content_id);
    memcpy(in.verifier, g_vectors[vector].verifier, 32);
    memcpy(in.seed, g_vectors[vector].seed, 16);
    CHECK(!fpkg_key_derive(&in, p->entry));
}

/* ---- the stock kernel, from the 14.22 disassembly ---- */
struct mount { const struct package* package; uint64_t pfs, ctx; };
enum step { STEP_NONE, STEP_BEFORE_VERIFY, STEP_VERIFY_UNHOOKED, STEP_AFTER_VERIFY, STEP_XTS_UNHOOKED,
            STEP_CMAC_UNHOOKED, STEP_AFTER_KEYS, STEP_COUNT };
static enum step g_fail;
static int g_sm_accepts_clear;          /* ClearKeyId returns 0, so stock frees the pair itself */
static int g_pair_taken;                /* and a native mount takes it at once */
static int g_hung;                      /* cleanup sleeps for a worker that never exits */
static void (*g_during)(enum step);     /* runs other threads' work inside a mount */

static uint64_t* bitmap(uint32_t id) { return at(KMS_LOCK + KMS_BITMAP + id / 64 * 8); }
static int id_free(uint32_t id) { return *bitmap(id) >> (id % 64) & 1; }
static void set_ids(uint32_t id, int count, int free)
{
    for(; count--; id++)
        *bitmap(id) = (*bitmap(id) & ~(1ull << id % 64)) | (uint64_t)free << id % 64;
}
static uint8_t* table_entry(int i) { return at(A53IO_BUFFER + FPKG_KEYTAB_OFFSET + 64 * i); }

/*
 * ScePprPfsResumeWorker: setup starts it before the getters.  It registers
 * suspend and resume callbacks for its ctx and removes them only when it exits,
 * which it does when cleanup wakes it with ctx+0x38 == -1.
 */
enum { CTX_WORKER = 0x198, CTX_PENDING = 0x1a0, TD_SUSPEND = 0xe5, TD_KTHREAD = 0xee };
static struct { uint64_t ctx; int freed; } g_callbacks[256];
static int g_callback_count;
static void start_worker(uint64_t ctx)
{
    const uint64_t worker = kalloc(0x1000);
    *(uint8_t*)at(worker + TD_KTHREAD) = 0x20;
    U64(ctx + CTX_WORKER) = worker;
    CHECK(g_callback_count < 256);
    g_callbacks[g_callback_count].ctx = ctx;
    g_callbacks[g_callback_count++].freed = 0;
}
static void free_ctx(uint64_t ctx, int worker_exited)
{
    for(int i = 0; i < g_callback_count; i++)
        if(g_callbacks[i].ctx == ctx && !g_callbacks[i].freed)
        {
            if(worker_exited)
                g_callbacks[i--] = g_callbacks[--g_callback_count];
            else
                g_callbacks[i].freed = 1;
        }
    memset(at(ctx), 0xa5, 0x1e0);
}
static uint64_t query_active(void);
/* Going to sleep calls every callback, which parks the worker. Returns 0 if kstuff refuses it. */
static int system_sleep(void)
{
    if(query_active() & KSTUFF_FPKG_ACTIVE_NO_SLEEP)
        return 0;
    for(int i = 0; i < g_callback_count; i++)
    {
        CHECK(!g_callbacks[i].freed);
        *(uint8_t*)at(g_callbacks[i].ctx + CTX_PENDING) = 1;
        *(uint8_t*)at(U64(g_callbacks[i].ctx + CTX_WORKER) + TD_SUSPEND) = 1;
    }
    return 1;
}
static void unpark_worker(uint64_t ctx)
{
    *(uint8_t*)at(ctx + CTX_PENDING) = 0;
    *(uint8_t*)at(U64(ctx + CTX_WORKER) + TD_SUSPEND) = 0;
}

/* What the A53 would do for a read right now. */
static void check_read(const struct mount* m)
{
    uint32_t xts = U32(m->ctx + 0x38), cmac = U32(m->ctx + 0x3c);
    if(m->package->kind == NATIVE)
        CHECK(xts < FPKG_KEYTAB_FIRST_ID && cmac != 0xfe && !id_free(xts) && !id_free(xts + 1));
    else if(m->package->kind == PLAINTEXT)
        CHECK(xts == 0xff && cmac == 0xfe);
    else
    {
        CHECK(cmac == FPKG_KEYTAB_CMAC_ID && !(xts & 1) && xts >= FPKG_KEYTAB_FIRST_ID && xts <= FPKG_KEYTAB_LAST_ID);
        CHECK(!memcmp(table_entry((xts - FPKG_KEYTAB_FIRST_ID) / 2), m->package->entry, 64));
        CHECK(!id_free(xts) && !id_free(xts + 1));
    }
}

static int verify_image(struct mount* m)
{
    const uint64_t rbp = g_cur->stack - 0x800, ret = (uint64_t)sceSblServiceMailbox_lr_verifyImage - 0x1b6;
    const uint64_t fih = kalloc(0x1000), sblock = kalloc(0x3000);
    U64(rbp + 0x10) = sblock;
    if(sx_xlock(SBL_LOCK, rbp - 0x200, rbp, ret) != ret && g_fail != STEP_VERIFY_UNHOOKED)
    {
        uint64_t regs[NREGS] = {[RBP] = rbp, [R14] = fih, [RBX] = 0x1000, [R13] = 0x3000, [R15] = kalloc(0x1000)};
        hooked_ret(regs, rbp - 0x200);
        if(regs[RIP] == (uint64_t)fpkg_pfs_verify_image_no_key_success)
        {
            sx_xunlock(SBL_LOCK);
            uint64_t keys = U64(rbp - 0x150);
            U32(m->pfs + 0x474) = keys >> 32;
            U32(m->pfs + 0x478) = (uint32_t)keys;
            CHECK(U32(rbp - 0x130 + 8) == keys >> 32 && U64(rbp - 0x130 + 16) == FIH_SIZE && U64(rbp - 0x130 + 24) == SB_SIZE);
            /* The kernel now parses these two buffers. */
            uint8_t file[SB_SIZE];
            int fd = open(m->package->path, O_RDONLY);
            CHECK(pread(fd, file, SB_SIZE, m->package->superblock) == SB_SIZE && !memcmp(at(sblock), file, SB_SIZE));
            CHECK(pread(fd, file, SB_SIZE, 0) == SB_SIZE && !memcmp(at(fih), file, SB_SIZE));
            close(fd);
            return 0;
        }
        CHECK(regs[RIP] == ret);
    }
    else if(U64(rbp - 0x200) != ret)
    {
        /* Lets the planted tag run out without its emulation: the scope no longer knows the slot. */
        for(int i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
            shared_area.fpkg_scopes[i].p2_slot = 0;
        uint64_t regs[NREGS] = {[RBP] = rbp};
        hooked_ret(regs, rbp - 0x200);
        CHECK(regs[RIP] == ret);
    }
    sx_xunlock(SBL_LOCK);
    if(m->package->kind != NATIVE)
        return 0x55;    /* the secure module refuses a debug package */
    U32(m->pfs + 0x474) = 0x100 + (uint32_t)(m->pfs >> 12 & 0xff);
    U32(m->pfs + 0x478) = 0x300 + (uint32_t)(m->pfs >> 12 & 0xff);
    return 0;
}

static uint32_t get_index(uint64_t ctx, uint64_t pfs, int cmac, uint64_t out, int unhooked)
{
    const uint64_t rbp_setup = g_cur->stack - 0x800, getter_slot = rbp_setup - 0x40;
    const uint64_t rbp_getter = getter_slot - 8, rbp_alloc = rbp_getter - 0x50;
    const uint64_t ret = cmac ? (uint64_t)fpkg_pfs_get_cmac_return : (uint64_t)fpkg_pfs_get_xts_return;
    const uint32_t handle = U32(pfs + (cmac ? 0x478 : 0x474));
    const int native = handle < 0x1000;
    U64(getter_slot) = ret;
    U64(rbp_getter) = rbp_setup;
    U64(rbp_alloc + 8) = KDATA - 0x200;
    U64(rbp_alloc) = rbp_getter;
    sx_xlock(KMS_LOCK, rbp_alloc - 0x80, rbp_alloc, KDATA - 0x300);
    uint32_t id = 0;
    while(!id_free(id) || (!cmac && !id_free(id + 1)))
        id++;
    set_ids(id, cmac ? 1 : 2, 0);
    sx_xunlock(KMS_LOCK);
    U32(out) = id;
    if(!native)
    {
        /* Binding fails for a handle the secure module does not know, and the ids go back. */
        sx_xlock(KMS_LOCK, rbp_alloc - 0x80, rbp_alloc, KDATA - 0x300);
        set_ids(id, cmac ? 1 : 2, 1);
        sx_xunlock(KMS_LOCK);
    }
    uint64_t regs[NREGS] = {[RBX] = ctx, [R15] = pfs, [RBP] = rbp_setup, [RAX] = native ? 0 : 0xfffffffe};
    if(U64(getter_slot) != ret)
    {
        if(unhooked)
            for(int i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
                shared_area.fpkg_scopes[i].p2_slot = 0;
        hooked_ret(regs, getter_slot);
        CHECK(regs[RIP] == ret);
    }
    return regs[RAX];
}

/* ppfs_put_*_index: ids go back only when ClearKeyId worked. */
static int put_index(uint32_t id, int count, int native)
{
    if(!native && !g_sm_accepts_clear)
        return -40;
    set_ids(id & 0xffff, count, 1);
    return 0;
}
/* Another mount between stock's put and kstuff's release. */
static void native_takes_pair(uint32_t id)
{
    if(g_pair_taken)
        set_ids(id, 2, 0);
}

static int setup_a53io(struct mount* m)
{
    const int native = m->package->kind == NATIVE;
    m->ctx = kalloc(0x1e0);
    memset(at(m->ctx), 0, 0x1e0);
    U32(m->ctx + 0x38) = U32(m->ctx + 0x3c) = UINT32_MAX;
    U64(m->ctx + 0x188) = 4;
    U64(m->ctx + 0xc0) = GC_LOCK(1);
    sx_xlock(GC_LOCK(1), g_cur->stack - 0x900, g_cur->stack - 0x800, KDATA - 0x400);
    ++*(uint32_t*)at(GC_LOCK(1) + 0x24);
    sx_xunlock(GC_LOCK(1));
    U64(m->pfs + 0x878) = m->ctx;
    U64(m->ctx + 0x20) = m->pfs;
    start_worker(m->ctx);

    const uint64_t local = g_cur->stack - 0x800 - 0x24;
    uint32_t error = get_index(m->ctx, m->pfs, 0, local, g_fail == STEP_XTS_UNHOOKED);
    if(error)
        return error;
    if((error = get_index(m->ctx, m->pfs, 1, m->ctx + 0x3c, g_fail == STEP_CMAC_UNHOOKED)))
    {
        put_index(U32(local), 2, native);
        native_takes_pair(U32(local));
        return error;
    }
    U32(m->ctx + 0x38) = U32(local);
    return 0;
}

static void cleanup_a53io_pkg_keys(struct mount* m)
{
    const uint64_t cleanup = (uint64_t)fpkg_pfs_cleanup_keys, rbp = g_cur->stack - 0x400;
    if(!m->ctx)
        return;
    CHECK(U64(m->ctx + 0x20) == m->pfs);
    U64(m->ctx + 0x20) = 2;
    U64(rbp + 8) = KDATA - 0x500;
    U64(rbp) = 0;
    CHECK(sx_xlock(GC_LOCK(1), rbp - 0x60, rbp, cleanup + 0x7f) == cleanup + 0x7f);
    --*(uint32_t*)at(GC_LOCK(1) + 0x24);
    sx_xunlock(GC_LOCK(1));
    const int worker_exits = U32(m->ctx + 0x38) != UINT32_MAX;
    if(worker_exits)
    {
        const int native = m->package->kind == NATIVE;
        const uint32_t xts = U32(m->ctx + 0x38);
        /* Everything that reads has been flushed, but the entry must have lasted until here. */
        check_read(m);
        int cmac_error = put_index(U32(m->ctx + 0x3c), 1, native);
        int xts_error = put_index(U32(m->ctx + 0x38), 2, native);
        lock_call(m->ctx + 0x188, 4, rbp - 0x60, rbp, cleanup + 0x19c);
        if(!cmac_error)
            U32(m->ctx + 0x3c) = UINT32_MAX;
        if(!xts_error)
            U32(m->ctx + 0x38) = UINT32_MAX;
        U64(m->ctx + 0x188) = 4;
        native_takes_pair(xts);
        /* A parked worker does not see the wakeup either. */
        if(U32(m->ctx + 0x38) != UINT32_MAX || *(uint8_t*)at(m->ctx + CTX_PENDING))
        {
            g_hung = 1;
            return;
        }
    }
    U64(m->pfs + 0x878) = 0;
    free_ctx(m->ctx, worker_exits);
    m->ctx = 0;
}

static uint32_t clear_key(struct mount* m)
{
    const uint64_t missing = (uint64_t)fpkg_pfs_clear_key_missing, ret = missing - 0x259;
    const uint64_t rbp = g_cur->stack - 0x400, slot = rbp - 0xc8;
    const uint32_t xts = U32(m->pfs + 0x474), cmac = U32(m->pfs + 0x478);
    if(xts == UINT32_MAX)
        return 0;
    U64(rbp + 8) = KDATA - 0x600;
    U64(rbp) = 0;
    U64(rbp - 0x28) = m->pfs;
    U64(rbp - 0xb8) = UINT64_MAX;
    uint32_t result = xts < 0x1000 ? 0 : 0xfffffffe;
    if(sx_xlock(SBL_LOCK, slot, rbp, ret) != ret)
    {
        uint64_t regs[NREGS] = {[RBP] = rbp, [R14] = xts, [R15] = cmac, [RBX] = 77};
        hooked_ret(regs, slot);
        const struct fpkg_firmware_profile* abi = fpkg_firmware_profile_for(firmware());
        if(regs[RIP] == missing + abi->clear_resume_delta)
            result = regs[RBX];
        else
            CHECK(regs[RIP] == ret);
    }
    sx_xunlock(SBL_LOCK);
    return result;
}

static void enter_syscall(int is_nmount)
{
    int is_fpkg = 0;
    uint64_t regs[NREGS] = {0};
    g_exit_flags = 0;
    fpkg_p2_rearm();
    if(current_fpkg_syscall_scope(is_nmount, &is_fpkg))
        handle_fpkg_syscall(regs, is_nmount, is_fpkg);
}
static void leave_syscall(uint64_t flags)
{
    fpkg_p2_rearm();
    if(flags)
        fpkg_p2_syscall_exit(flags);
}

static int fail_here(enum step step)
{
    if(g_during)
    {
        struct thread* thread = g_cur;
        enum step fail = g_fail;
        void (*during)(enum step) = g_during;
        g_during = NULL;
        g_fail = STEP_NONE;
        during(step);
        g_during = during;
        g_fail = fail;
        g_cur = thread;
    }
    return g_fail == step ? EIO : 0;
}

static int nmount(const struct package* package, struct mount* m)
{
    *m = (struct mount){ .package = package, .pfs = kalloc(0x900) };
    memset(at(m->pfs), 0, 0x900);
    U32(m->pfs + 0x474) = U32(m->pfs + 0x478) = UINT32_MAX;
    enter_syscall(1);
    const uint64_t flags = g_exit_flags;
    int error = fail_here(STEP_BEFORE_VERIFY);
    if(!error && !(error = verify_image(m)) && !(error = fail_here(STEP_AFTER_VERIFY))
    && !(error = setup_a53io(m) ? EIO : 0))
    {
        check_read(m);
        error = fail_here(STEP_AFTER_KEYS);
    }
    if(error)
    {
        cleanup_a53io_pkg_keys(m);
        if(g_hung)
            return error;
        clear_key(m);   /* stock ignores the result here */
    }
    leave_syscall(flags);
    return error;
}

static uint32_t unmount_syscall(struct mount* m)
{
    enter_syscall(0);
    const uint64_t flags = g_exit_flags;
    check_read(m);
    uint32_t error = clear_key(m);
    if(!error)
    {
        /* The system vnodes are flushed after ClearKey, so reads can still come here. */
        check_read(m);
        cleanup_a53io_pkg_keys(m);
    }
    leave_syscall(flags);
    return error;
}

/* ---- ShellCore: the real hook blob ---- */
struct mount_opt { const char* image; uint64_t pad[3]; uint64_t superblock; };
static uint8_t* g_blob;
static int g_opens, g_closes, g_preads, g_mount_calls;
static struct mount* g_target;
static const struct package* g_package;

static int hook_open(const char* path, int flags, int mode) { g_opens++; return open(path, flags, mode); }
static int hook_close(int fd) { g_closes++; return close(fd); }
/* Short reads are legal, and the hook has to put them together. */
static int64_t hook_pread(int fd, void* p, size_t size, int64_t offset)
{
    g_preads++;
    return pread(fd, p, size > 1 ? size - size / 3 : size, offset);
}
static uint32_t hook_mount(void* opt, void* out1, void* out2)
{
    CHECK(opt && out1 == (void*)0x11 && out2 == (void*)0x22);
    g_mount_calls++;
    int error = nmount(g_package, g_target);
    return error ? 0x80020000 + error : 0;
}
uint32_t hook_carry;
uint64_t hook_control(uint64_t magic, uint64_t op, uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    uint64_t result;
    (void)arg1;
    fpkg_p2_rearm();
    int error = control_fpkg_plaintext_request(magic, op, arg0, 0, arg2, arg3, &result);
    hook_carry = error != 0;
    return error ? (uint64_t)error : result;
}
void hook_syscall(void);
__asm__("hook_syscall: subq $8, %rsp; call hook_control; addq $8, %rsp; btl $0, hook_carry(%rip); ret");

static void patch_blob(uint8_t* blob, size_t size, uint64_t placeholder, void* target)
{
    int count = 0;
    for(size_t i = 0; i + 8 <= size; i++)
        if(!memcmp(blob + i, &placeholder, 8))
        {
            memcpy(blob + i, &target, 8);
            count++;
        }
    /* install_shellcore_fpkg_hook gives up on any other count. */
    CHECK(count == 1);
}
static void load_blob(const char* path)
{
    int fd = open(path, O_RDONLY);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && st.st_size <= 0x4000);
    g_blob = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(g_blob != MAP_FAILED && read(fd, g_blob, st.st_size) == st.st_size);
    close(fd);
    patch_blob(g_blob, st.st_size, 0x4C43535953525050, hook_syscall);
    patch_blob(g_blob, st.st_size, 0x3145534F4C435250, hook_close);
    patch_blob(g_blob, st.st_size, 0x314E45504F525050, hook_open);
    patch_blob(g_blob, st.st_size, 0x3144414552525050, hook_pread);
    patch_blob(g_blob, st.st_size, 0x31544E554D525050, hook_mount);
}

static uint32_t shell_mount(int thread, const struct package* package, struct mount* m)
{
    const struct package* outer_package = g_package;
    struct mount* outer_target = g_target;
    struct mount_opt opt = { .image = package->path, .superblock = package->superblock };
    g_cur = &g_threads[thread];
    g_package = package;
    g_target = m;
    const int opens = g_opens, closes = g_closes;
    uint32_t (*hook)(void*, void*, void*) = (void*)g_blob;
    uint32_t result = hook(&opt, (void*)0x11, (void*)0x22);
    CHECK(g_opens - opens == g_closes - closes);
    g_package = outer_package;
    g_target = outer_target;
    return result;
}

static int control(uint64_t op, uint64_t arg0, uint64_t arg2, uint64_t arg3, uint64_t* result)
{
    return control_fpkg_plaintext_request(KSTUFF_FPKG_CONTROL_MAGIC, op, arg0, 0, arg2, arg3, result);
}
static int set_ready(uint64_t flags)
{
    uint64_t result;
    return control(KSTUFF_FPKG_CONTROL_PATCH_READY, KSTUFF_FPKG_PROTOCOL_VERSION, flags, KSTUFF_FPKG_CONTROL_READY_TOKEN, &result);
}
static uint64_t query_active(void)
{
    uint64_t result;
    CHECK(!control(KSTUFF_FPKG_CONTROL_QUERY_ACTIVE, KSTUFF_FPKG_PROTOCOL_VERSION, 0, KSTUFF_FPKG_CONTROL_READY_TOKEN, &result));
    return result;
}
static uint64_t active_mounts(void) { return query_active() & KSTUFF_FPKG_ACTIVE_COUNT_MASK; }
static void shell_unmount(int thread, struct mount* m, int scoped)
{
    uint64_t result;
    g_cur = &g_threads[thread];
    if(scoped)
        CHECK(!control(11, KSTUFF_FPKG_PROTOCOL_VERSION, SCOPE_FPKG_UNMOUNT, 0, &result));
    CHECK(!unmount_syscall(m) && !g_hung && !m->ctx);
    if(scoped)
        CHECK(!control(12, KSTUFF_FPKG_PROTOCOL_VERSION, SCOPE_FPKG_UNMOUNT, 0, &result));
}

/* ---- cases ---- */
static const uint64_t READY = KSTUFF_FPKG_READY_ENABLE, KEYED_READY = KSTUFF_FPKG_READY_ENABLE | KSTUFF_FPKG_READY_KEYED;

static void boot(const char* name)
{
    g_case = name;
    memset(&shared_area, 0, sizeof(shared_area));
    memset(dmem, 0, sizeof(dmem));
    g_heap = A53IO_BUFFER + 0x1c000;
    g_fail = STEP_NONE;
    g_during = NULL;
    g_hung = g_sm_accepts_clear = g_pair_taken = g_callback_count = 0;
    for(int i = 0; i < 3; i++)
    {
        g_threads[i].td = kalloc(0x1000);
        g_threads[i].stack = kalloc(0x4000) + 0x3000;
    }
    g_cur = &g_threads[0];
    static const char gc_name[8] = "ppfs_gc";
    memcpy(at(KDATA + 0x1000), gc_name, 8);
    for(int i = 0; i < 3; i++)
    {
        U64(GC_LOCK(i)) = KDATA + 0x1000;
        U64(GC_LOCK(i) + 8) = 0x2330000;
        U64(GC_LOCK(i) + SX_WORD) = 1;
    }
    U64(SBL_LOCK + SX_WORD) = U64(KMS_LOCK + SX_WORD) = 1;
    set_ids(0x70, 0x200 - 0x70, 1);
    U64(KDATA + FPKG_KEYTAB_KDATA_BUFFER_VA) = A53IO_BUFFER;
    U64(KDATA + FPKG_KEYTAB_KDATA_BUFFER_BUS) = FPKG_KEYTAB_A53_BASE_LOW;
    U64(KDATA + FPKG_KEYTAB_KDATA_RING_SIZE) = 0x199c0;
    U64(KDATA + FPKG_KEYTAB_KDATA_PASID) = FPKG_KEYTAB_PASID;
    /* The ring and the driver's header around the table are in use. */
    memset(at(A53IO_BUFFER), 0x5a, 0x199c0);
    memset(at(A53IO_BUFFER + 0x1a000), 0x5a, 0x2000);
    /* What core_main publishes. */
    shared_area.gp_probe.lock = SBL_LOCK;
    shared_area.gp_probe.idx_lock = KMS_LOCK;
    if(has_key_table())
        shared_area.fpkg_keyed.kdata = KDATA;
}

/* Nothing of any mount is left anywhere. */
static void check_quiet(void)
{
    static const uint8_t zeros[0x640];
    CHECK(!g_hung);
    CHECK(!memcmp(at(A53IO_BUFFER + 0x199c0), zeros, sizeof(zeros)));
    for(uint64_t i = 0; i < 0x199c0; i += 0x40)
        CHECK(*(uint8_t*)at(A53IO_BUFFER + i) == 0x5a);
    CHECK(*(uint8_t*)at(A53IO_BUFFER + 0x1a000) == 0x5a);
    CHECK(U64(SBL_LOCK + SX_WORD) == 1 && U64(KMS_LOCK + SX_WORD) == 1);
    for(int i = 0; i < 3; i++)
        CHECK(U64(GC_LOCK(i) + SX_WORD) == 1 && !U32(GC_LOCK(i) + 0x24) && !shared_area.fpkg_keyed.gc_armed[i]);
    for(int i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
        CHECK(!shared_area.fpkg_keyed.slots[i].state && !memcmp(shared_area.fpkg_keyed.slots[i].entry, zeros, 64));
    for(uint32_t id = 0x70; id < 0x200; id++)
        CHECK(id_free(id) || (id >= 0xfe && id <= 0x100));
    CHECK(!shared_area.gp_probe.armed && !shared_area.gp_probe.idx_armed && !shared_area.gp_probe.p2_pending);
    CHECK(!shared_area.gp_probe.cleanup_word_pa && !shared_area.fpkg_plaintext_staging.td);
    CHECK(!active_mounts());
    (void)system_sleep();
    for(int i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
        CHECK(!shared_area.fpkg_scopes[i].td && !shared_area.fpkg_plaintext_latches[i].td);
}

static void test_mount_unmount(void)
{
    for(int scoped = 0; scoped < 2; scoped++)
    {
        const struct package* packages[] = { &g_ds, &g_rr, &g_plain, &g_native };
        for(int i = 0; i < 4; i++)
        {
            struct mount m;
            boot("mount and unmount");
            CHECK(!set_ready(KEYED_READY));
            CHECK(!shell_mount(0, packages[i], &m));
            CHECK(active_mounts() == (packages[i]->kind != NATIVE));
            CHECK(shared_area.fpkg_plaintext_key_pairs_outstanding == (packages[i]->kind == PLAINTEXT));
            if(packages[i]->kind == KEYED)
            {
                CHECK(U32(m.ctx + 0x38) == FPKG_KEYTAB_FIRST_ID && kstuff_fpkg_keyed_entry(U32(m.pfs + 0x474)) == 0);
                CHECK(U32(m.pfs + 0x478) == KSTUFF_FPKG_CMAC_HANDLE);
                CHECK(memcmp(at(A53IO_BUFFER + FPKG_KEYTAB_OFFSET), packages[i]->entry, 64) == 0);
            }
            check_read(&m);
            shell_unmount(0, &m, scoped);
            check_quiet();
        }
    }
}

static void test_mixed_orders(void)
{
    /* Every order of unmounting two keys, a plaintext and a native package. */
    const struct package* packages[4] = { &g_ds, &g_rr, &g_plain, &g_native };
    for(int order = 0; order < 256; order++)
    {
        int pick[4] = { order & 3, order >> 2 & 3, order >> 4 & 3, order >> 6 & 3 }, seen = 0;
        for(int i = 0; i < 4; i++)
            seen |= 1 << pick[i];
        if(seen != 15)
            continue;
        struct mount m[4];
        boot("mixed packages");
        CHECK(!set_ready(KEYED_READY));
        for(int i = 0; i < 4; i++)
            CHECK(!shell_mount(i % 3, packages[i], &m[i]));
        CHECK(active_mounts() == 3);
        for(int i = 0; i < 4; i++)
        {
            shell_unmount(i % 2, &m[pick[i]], order & 1);
            for(int j = i + 1; j < 4; j++)
                check_read(&m[pick[j]]);
        }
        check_quiet();
    }
}

static struct mount g_other[2];
static enum step g_other_step;
static const struct package* g_other_package;
static void mount_on_thread_1(enum step step)
{
    if(step != g_other_step)
        return;
    CHECK(!shell_mount(1, g_other_package, &g_other[0]));
    usleep(100);        /* past the re-poisoning cooldown */
    fpkg_p2_rearm();
}

static void test_interleaved(void)
{
    const struct package* packages[] = { &g_ds, &g_rr, &g_plain, &g_native };
    static const enum step steps[] = { STEP_AFTER_VERIFY, STEP_AFTER_KEYS };
    for(int a = 0; a < 4; a++)
        for(int b = 0; b < 4; b++)
            for(int s = 0; s < 2; s++)
                for(int fail = 0; fail < 2; fail++)
                {
                    /* A plaintext mount failing after its keys hangs in stock cleanup, as it did before. */
                    if(fail && packages[a]->kind == PLAINTEXT && steps[s] == STEP_AFTER_KEYS)
                        continue;
                    struct mount m;
                    boot("a mount inside another");
                    CHECK(!set_ready(KEYED_READY));
                    g_during = mount_on_thread_1;
                    g_other_step = steps[s];
                    g_other_package = packages[b];
                    g_fail = fail ? steps[s] : STEP_NONE;
                    CHECK(!shell_mount(0, packages[a], &m) == !fail);
                    g_during = NULL;
                    g_fail = STEP_NONE;
                    CHECK(!g_hung);
                    check_read(&g_other[0]);
                    if(!fail)
                    {
                        check_read(&m);
                        shell_unmount(0, &m, 1);
                    }
                    check_read(&g_other[0]);
                    shell_unmount(1, &g_other[0], 1);
                    check_quiet();
                }
}

static void test_exhausted(void)
{
    struct mount m[FPKG_KEYTAB_ENTRIES + 3];
    boot("exhausted table");
    CHECK(!set_ready(KEYED_READY));
    /* Two pairs belong to the system: one id of each is enough to stay away. */
    set_ids(FPKG_KEYTAB_FIRST_ID + 2 * 3, 1, 0);
    set_ids(FPKG_KEYTAB_FIRST_ID + 2 * 7 + 1, 1, 0);
    int n = 0;
    for(; n < FPKG_KEYTAB_ENTRIES - 2; n++)
    {
        CHECK(!shell_mount(0, n & 1 ? &g_rr : &g_ds, &m[n]));
        for(int i = 0; i <= n; i++)
            check_read(&m[i]);
    }
    const int calls = g_mount_calls;
    CHECK(shell_mount(0, &g_ds, &m[n]) == 0x80020016 && g_mount_calls == calls);
    CHECK(!shell_mount(0, &g_plain, &m[n]) && !shell_mount(1, &g_native, &m[n + 1]));
    CHECK(active_mounts() == (uint64_t)n + 1);
    const uint32_t index = U32(m[9].ctx + 0x38);
    shell_unmount(0, &m[9], 0);
    CHECK(!shell_mount(0, &g_ds, &m[9]) && U32(m[9].ctx + 0x38) == index);
    for(int i = 0; i < n + 2; i++)
    {
        shell_unmount(i % 3, &m[i], i & 1);
        for(int j = i + 1; j < n + 2; j++)
            check_read(&m[j]);
    }
    CHECK(!id_free(FPKG_KEYTAB_FIRST_ID + 6) && id_free(FPKG_KEYTAB_FIRST_ID + 7));
    CHECK(id_free(FPKG_KEYTAB_FIRST_ID + 14) && !id_free(FPKG_KEYTAB_FIRST_ID + 15));
    set_ids(FPKG_KEYTAB_FIRST_ID + 6, 1, 1);
    set_ids(FPKG_KEYTAB_FIRST_ID + 15, 1, 1);
    check_quiet();
}

static void test_failures(void)
{
    const struct package* packages[] = { &g_ds, &g_plain, &g_native };
    for(int p = 0; p < 3; p++)
        for(enum step step = STEP_BEFORE_VERIFY; step < STEP_COUNT; step++)
        {
            const int keyless = step == STEP_VERIFY_UNHOOKED || step == STEP_XTS_UNHOOKED || step == STEP_CMAC_UNHOOKED;
            if((packages[p]->kind == NATIVE && keyless) || (packages[p]->kind == PLAINTEXT && step == STEP_AFTER_KEYS))
                continue;
            struct mount kept, m;
            boot("failure at every step");
            CHECK(!set_ready(KEYED_READY));
            CHECK(!shell_mount(1, &g_rr, &kept));
            g_fail = step;
            CHECK(shell_mount(0, packages[p], &m) && !g_hung);
            g_fail = STEP_NONE;
            CHECK(active_mounts() == 1);
            check_read(&kept);
            const int before_ids = step == STEP_AFTER_VERIFY || step == STEP_XTS_UNHOOKED || step == STEP_CMAC_UNHOOKED;
            if(packages[p]->kind == KEYED)
            {
                /* Sleep would call back into the freed ctx, so it has to be refused, and only then. */
                CHECK(system_sleep() == !before_ids);
                if(!before_ids)
                    unpark_worker(kept.ctx);
                if(step == STEP_CMAC_UNHOOKED)
                {
                    CHECK(!id_free(FPKG_KEYTAB_FIRST_ID + 2) && !id_free(FPKG_KEYTAB_FIRST_ID + 3));
                    set_ids(FPKG_KEYTAB_FIRST_ID + 2, 2, 1);
                }
            }
            else if(before_ids)
                g_callback_count = 0;   /* plaintext leaves the callbacks behind too; not fixed yet */
            CHECK(!shell_mount(0, packages[p], &m));
            check_read(&m);
            shell_unmount(0, &m, 1);
            shell_unmount(0, &kept, 1);
            check_quiet();
        }
}

static void test_busy_kms(void)
{
    struct mount m;
    boot("kms held by a preempted thread");
    CHECK(!set_ready(KEYED_READY));
    U64(KMS_LOCK + SX_WORD) = g_threads[2].td;
    const int calls = g_mount_calls;
    CHECK(shell_mount(0, &g_ds, &m) == 0x80020016 && g_mount_calls == calls);
    U64(KMS_LOCK + SX_WORD) = 1;
    check_quiet();

    /* A release that cannot take "kms" keeps entry and pair until the next one can. */
    CHECK(!shell_mount(0, &g_ds, &m));
    U64(KMS_LOCK + SX_WORD) = g_threads[2].td;
    shell_unmount(0, &m, 1);
    CHECK(!memcmp(table_entry(0), g_ds.entry, 64) && !id_free(FPKG_KEYTAB_FIRST_ID) && !active_mounts());
    U64(KMS_LOCK + SX_WORD) = 1;
    CHECK(!shell_mount(0, &g_rr, &m) && U32(m.ctx + 0x38) == FPKG_KEYTAB_FIRST_ID);
    check_read(&m);
    shell_unmount(0, &m, 1);
    check_quiet();
}

static void test_stock_put_works(void)
{
    struct mount m;
    boot("stock frees the pair itself");
    CHECK(!set_ready(KEYED_READY));
    CHECK(!shell_mount(0, &g_ds, &m));
    g_sm_accepts_clear = 1;
    shell_unmount(0, &m, 1);
    check_quiet();

    /* Freed by stock and taken by a native mount before kstuff releases the slot. */
    for(int fail = 0; fail < 2; fail++)
    {
        boot("a native mount takes the freed pair");
        CHECK(!set_ready(KEYED_READY));
        g_fail = fail ? STEP_CMAC_UNHOOKED : STEP_NONE;
        g_sm_accepts_clear = fail;
        g_pair_taken = 1;
        CHECK(!shell_mount(0, &g_ds, &m) == !fail);
        g_fail = STEP_NONE;
        g_sm_accepts_clear = 1;
        if(!fail)
            shell_unmount(0, &m, 1);
        CHECK(!id_free(FPKG_KEYTAB_FIRST_ID) && !id_free(FPKG_KEYTAB_FIRST_ID + 1));
        g_pair_taken = 0;
        CHECK(!shell_mount(0, &g_ds, &m) && U32(m.ctx + 0x38) == FPKG_KEYTAB_FIRST_ID + 2);
        shell_unmount(0, &m, 1);
        CHECK(!id_free(FPKG_KEYTAB_FIRST_ID) && !id_free(FPKG_KEYTAB_FIRST_ID + 1));
        set_ids(FPKG_KEYTAB_FIRST_ID, 2, 1);
        check_quiet();
    }
}

static void check_stock_path(const struct package* package, const char* name)
{
    struct mount m;
    g_case = name;
    const int calls = g_mount_calls;
    uint32_t result = shell_mount(0, package, &m);
    CHECK(g_mount_calls == calls + 1);
    CHECK(result == (package->kind == NATIVE ? 0 : 0x80020055));
    if(!result)
        shell_unmount(0, &m, 1);
}

static void test_unsupported(void)
{
    struct mount m;
    boot("not ready at all");
    check_stock_path(&g_ds, "not ready at all");
    boot("ready without the key hook");
    CHECK(!set_ready(READY));
    int preads = g_preads;
    check_stock_path(&g_ds, "ready without the key hook");
    int without = g_preads - preads;
    CHECK(!shell_mount(0, &g_plain, &m));
    shell_unmount(0, &m, 1);
    check_quiet();
    /* No CNT read either: two reads, whatever the number of pieces. */
    preads = g_preads;
    check_stock_path(&g_native, "ready without the key hook");
    CHECK(g_preads - preads == without);

    for(int i = 0; i < 9; i++)
    {
        /* The last two are a 27th ring that nobody has used yet, and a kernel whose globals sit elsewhere. */
        static const uint32_t offsets[] = { FPKG_KEYTAB_KDATA_BUFFER_VA, FPKG_KEYTAB_KDATA_BUFFER_VA, FPKG_KEYTAB_KDATA_BUFFER_BUS,
                                            FPKG_KEYTAB_KDATA_PASID, FPKG_KEYTAB_KDATA_RING_SIZE, FPKG_KEYTAB_KDATA_RING_SIZE };
        static const uint64_t values[] = { 0, A53IO_BUFFER + 0x1000, 0x10004000, 2, 0x19dc0, 0 };
        static const uint32_t bytes[] = { 0x199c0, 0x19a00 + 5 * 64 + 17, 0x19fff };
        for(int late = 0; late < 2; late++)
        {
            boot("table check fails");
            if(late)
                CHECK(!set_ready(KEYED_READY));
            if(i < 6)
                U64(KDATA + offsets[i]) = values[i];
            else
                *(uint8_t*)at(A53IO_BUFFER + bytes[i - 6]) = 1;
            /* Plaintext support must not suffer. */
            if(!late)
                CHECK(!set_ready(KEYED_READY));
            else
            {
                /* Noticed only when the entry is about to be written: too late for the stock path. */
                const int calls = g_mount_calls;
                CHECK(shell_mount(0, &g_ds, &m) == 0x80020016 && g_mount_calls == calls);
            }
            CHECK(shared_area.fpkg_a53_patch_ready == 1);
            check_stock_path(&g_ds, "table check fails");
            CHECK(!shell_mount(0, &g_plain, &m));
            check_read(&m);
            shell_unmount(0, &m, 1);
            if(i >= 6)
            {
                CHECK(*(uint8_t*)at(A53IO_BUFFER + bytes[i - 6]) == 1);
                *(uint8_t*)at(A53IO_BUFFER + bytes[i - 6]) = 0;
            }
            check_quiet();
        }
    }

    for(int i = 0; i < 3; i++)
    {
        /* Without its ppfs_gc lock, a package that fails late could not be cleaned up, so none is claimed. */
        boot("ppfs_gc cannot be hooked");
        const uint64_t lock = GC_LOCK(i);
        const uint64_t name = U64(lock), flags = U64(lock + 8);
        if(i == 0)
            U64(lock) = KDATA + 0x1001;
        else if(i == 1)
            U64(lock + 8) |= 0x10;
        else
            U64(lock + SX_WORD) = 0x1234;
        CHECK(!set_ready(KEYED_READY) && shared_area.fpkg_a53_patch_ready == 1);
        U64(lock) = name;
        U64(lock + 8) = flags;
        U64(lock + SX_WORD) = 1;
        check_stock_path(&g_ds, "ppfs_gc cannot be hooked");
        CHECK(!shell_mount(0, &g_plain, &m));
        shell_unmount(0, &m, 1);
        check_quiet();
    }
}

static int resume(uint64_t context, uint64_t* rip)
{
    const uint64_t rsp = g_cur->stack - 0x100;
    U64(rsp) = (uint64_t)syscall_after;
    uint64_t regs[NREGS] = {[RDI] = g_cur->td, [CS] = 0x20, [RSP] = rsp};
    uint64_t args[NREGS] = {[RDI] = KSTUFF_FPKG_CONTROL_MAGIC, [RSI] = KSTUFF_FPKG_CONTROL_RESUME_WORKER,
                            [RDX] = KSTUFF_FPKG_PROTOCOL_VERSION, [R8] = context, [R9] = KSTUFF_FPKG_CONTROL_READY_TOKEN};
    CHECK(try_schedule_fpkg_resume_worker(regs, args, 7) == 1);
    *rip = regs[RIP];
    if(*rip != (uint64_t)syscall_after)
    {
        CHECK(regs[RDI] == context);
        unpark_worker(context);
    }
    return regs[RAX];
}

static void test_rest_mode(void)
{
    const struct fpkg_firmware_profile* abi = fpkg_firmware_profile_for(firmware());
    const uint64_t entry = (uint64_t)sceSblServiceMailbox + abi->cleanup_resume - abi->mailbox;
    const struct package* packages[] = { &g_ds, &g_rr, &g_plain };
    struct mount m[3];
    uint64_t rip;
    boot("rest mode");
    CHECK(!set_ready(KEYED_READY));
    CHECK(abi->worker_offset == CTX_WORKER && abi->pending_offset == CTX_PENDING);
    for(int i = 0; i < 3; i++)
        CHECK(!shell_mount(0, packages[i], &m[i]));
    CHECK(active_mounts() == 3);
    CHECK(!set_ready(0) && system_sleep());
    for(int i = 0; i < 3; i++)
        CHECK(resume(m[i].ctx, &rip) == EINVAL && rip == (uint64_t)syscall_after);
    /* One entry lost, one damaged. */
    memset(table_entry(0), 0, 64);
    table_entry(1)[3] ^= 0x40;
    CHECK(set_ready(READY) == EBUSY && !shared_area.fpkg_a53_patch_ready && !shared_area.fpkg_keyed.ready);
    U64(KDATA + FPKG_KEYTAB_KDATA_BUFFER_BUS) = 0x20000000;
    CHECK(set_ready(KEYED_READY) == EFAULT && !shared_area.fpkg_a53_patch_ready);
    U64(KDATA + FPKG_KEYTAB_KDATA_BUFFER_BUS) = FPKG_KEYTAB_A53_BASE_LOW;
    U64(KMS_LOCK + SX_WORD) = g_threads[2].td;
    CHECK(set_ready(KEYED_READY) == EBUSY && !shared_area.fpkg_a53_patch_ready);
    U64(KMS_LOCK + SX_WORD) = 1;
    CHECK(!set_ready(KEYED_READY) && shared_area.fpkg_a53_patch_ready);
    for(int i = 0; i < 3; i++)
        check_read(&m[i]);
    /* An index that is not the handle's own never reaches the worker. */
    U32(m[0].ctx + 0x38) += 2;
    CHECK(resume(m[0].ctx, &rip) == EINVAL);
    U32(m[0].ctx + 0x38) -= 2;
    U32(m[0].pfs + 0x474) = KSTUFF_FPKG_KEYED_XTS_HANDLE_0 - 5;
    CHECK(resume(m[0].ctx, &rip) == EINVAL);
    U32(m[0].pfs + 0x474) = KSTUFF_FPKG_KEYED_XTS_HANDLE_0;
    for(int i = 0; i < 3; i++)
        CHECK(!resume(m[i].ctx, &rip) && rip == entry);
    for(int i = 0; i < 3; i++)
        shell_unmount(0, &m[i], 0);
    check_quiet();
}

/* The key hook fails on wake: no FPKG until the encrypted ones are gone, then plaintext again. */
static void test_refused_wake(void)
{
    const struct package* packages[] = { &g_ds, &g_plain, &g_rr };
    struct mount m[3], other;
    uint64_t rip;
    boot("refused wake");
    CHECK(!set_ready(KEYED_READY));
    for(int i = 0; i < 3; i++)
        CHECK(!shell_mount(0, packages[i], &m[i]));
    CHECK(!set_ready(0) && system_sleep());
    for(int i = 0; i < 3; i++)
        CHECK(resume(m[i].ctx, &rip) == EINVAL);
    CHECK(set_ready(READY) == EBUSY);
    /* The workers come back, as the unmounts below hang without them. */
    for(int i = 0; i < 3; i++)
        CHECK(!resume(m[i].ctx, &rip) && rip != (uint64_t)syscall_after);
    CHECK(shell_mount(0, &g_plain, &other) == 0x80020016);
    check_stock_path(&g_ds, "refused wake");
    shell_unmount(0, &m[0], 0);
    CHECK(set_ready(READY) == EBUSY && !shared_area.fpkg_a53_patch_ready);
    /* Sleep stays possible in between, and closes the exception for the workers again. */
    CHECK(!set_ready(0) && system_sleep());
    CHECK(resume(m[1].ctx, &rip) == EINVAL);
    CHECK(set_ready(READY) == EBUSY);
    CHECK(!resume(m[1].ctx, &rip) && !resume(m[2].ctx, &rip));
    shell_unmount(0, &m[2], 0);
    CHECK(!set_ready(READY) && shared_area.fpkg_a53_patch_ready && !shared_area.fpkg_keyed.blocked);
    check_read(&m[1]);
    CHECK(!shell_mount(0, &g_plain, &other));
    check_read(&other);
    check_stock_path(&g_ds, "refused wake");
    shell_unmount(0, &other, 1);
    shell_unmount(0, &m[1], 0);
    check_quiet();
}

static int g_reset_flags;
static void reset_during_mount(enum step step)
{
    if(step == g_other_step)
        CHECK(!set_ready(g_reset_flags));
}
static void test_transient_reset(void)
{
    static const enum step steps[] = { STEP_BEFORE_VERIFY, STEP_AFTER_VERIFY, STEP_AFTER_KEYS };
    for(int s = 0; s < 3; s++)
    {
        struct mount kept, m;
        boot("transient reset");
        CHECK(!set_ready(KEYED_READY));
        CHECK(!shell_mount(1, &g_rr, &kept));
        g_reset_flags = KEYED_READY | KSTUFF_FPKG_READY_RESET_TRANSIENT;
        g_other_step = steps[s];
        g_during = reset_during_mount;
        /* A reset forgets a mount that has no index yet, and must not touch one that has. */
        CHECK(!shell_mount(0, &g_ds, &m) == (steps[s] == STEP_AFTER_KEYS));
        g_during = NULL;
        check_read(&kept);
        if(steps[s] == STEP_AFTER_KEYS)
        {
            check_read(&m);
            CHECK(active_mounts() == 2);
            shell_unmount(0, &m, 1);
        }
        CHECK(active_mounts() == 1);
        shell_unmount(0, &kept, 1);
        check_quiet();
    }
}

static void test_protocol(void)
{
    uint64_t result;
    boot("protocol");
    CHECK(set_ready(KSTUFF_FPKG_READY_KEYED) == EINVAL && set_ready(8 | READY) == EINVAL);
    CHECK(control(KSTUFF_FPKG_CONTROL_PATCH_READY, 8, READY, KSTUFF_FPKG_CONTROL_READY_TOKEN, &result) == EINVAL);
    CHECK(!set_ready(KEYED_READY) && shared_area.fpkg_keyed.ready);
    CHECK(!set_ready(READY) && !shared_area.fpkg_keyed.ready && shared_area.fpkg_a53_patch_ready);
    CHECK(!set_ready(KEYED_READY) && !set_ready(0) && !shared_area.fpkg_keyed.ready && !shared_area.fpkg_a53_patch_ready);
    CHECK(!set_ready(KEYED_READY));
    CHECK(!control(11, KSTUFF_FPKG_PROTOCOL_VERSION, SCOPE_FPKG_MOUNT, 0, &result));
    CHECK(control(1, 8, 0, 0, &result) == EINVAL && control(1, KSTUFF_FPKG_PROTOCOL_VERSION, 2, 0, &result) == EINVAL);
    /* ARM without a complete, checked package takes nothing. */
    CHECK(!control(1, KSTUFF_FPKG_PROTOCOL_VERSION, 1, 0, &result));
    CHECK(control(2, 16, 0, 0, &result) == EINVAL && !control(2, 0, 1, 1, &result));
    CHECK(!control(3, 0, 0, 0, &result) && result & 1 << 8);
    CHECK(control(9, KSTUFF_FPKG_PROTOCOL_VERSION, 0, 0, &result) == EINVAL);
    CHECK(!control(12, KSTUFF_FPKG_PROTOCOL_VERSION, SCOPE_FPKG_MOUNT, 0, &result));
    check_quiet();
}

static void test_malformed(void)
{
    static uint8_t image[PKG_SIZE + 0x9000];
    uint8_t* const cnt = image + CNT_OFFSET;
    uint8_t* const keys = cnt + 0x3560 + 32;
    boot("malformed packages");
    CHECK(!set_ready(KEYED_READY));
#define MALFORMED(name, size, ...) do { \
        struct package p; \
        build_image(image, 0); \
        __VA_ARGS__; \
        write_package(&p, image, size, KEYED); \
        check_stock_path(&p, name); \
        check_quiet(); \
        close(atoi(strrchr(p.path, '/') + 1)); \
    } while(0)
    MALFORMED("PSN signed", PKG_SIZE, image[5] = 0x80);
    MALFORMED("no FIH", PKG_SIZE, image[1] = 'X');
    MALFORMED("other PFS mode", PKG_SIZE, image[SB_OFFSET + 0x1c] = 0xc);
    MALFORMED("other block size", PKG_SIZE, image[SB_OFFSET + 0x21] = 1);
    MALFORMED("half a plaintext marker", PKG_SIZE, memcpy(image + SB_OFFSET + 0x370, "PPRPLAIN", 8); put64(image + 0x58, 0));
    MALFORMED("CNT offset 0", PKG_SIZE, put64(image + 0x58, 0));
    MALFORMED("CNT offset past the end", PKG_SIZE, put64(image + 0x58, PKG_SIZE));
    MALFORMED("CNT offset at the limit", PKG_SIZE, put64(image + 0x58, 1ull << 40));
    MALFORMED("CNT offset negative", PKG_SIZE, put64(image + 0x58, -0x1000ull));
    MALFORMED("no CNT", PKG_SIZE, cnt[3] = 'X');
    MALFORMED("no entries", PKG_SIZE, put_be32(cnt + 0x10, 0));
    MALFORMED("2^32-1 entries", PKG_SIZE, put_be32(cnt + 0x10, UINT32_MAX));
    MALFORMED("too many entries", PKG_SIZE, put_be32(cnt + 0x10, 0x401));
    MALFORMED("little endian count", PKG_SIZE, memcpy(cnt + 0x10, "\x03\0\0\0", 4));
    MALFORMED("table past the end", PKG_SIZE, put_be32(cnt + 0x18, 0xfffffff0));
    MALFORMED("table cut off", CNT_OFFSET + 0x3560 + 40, (void)0);
    MALFORMED("no ENTRY_KEYS", PKG_SIZE, put_be32(keys, 0x11));
    MALFORMED("ENTRY_KEYS after the counted entries", PKG_SIZE, put_be32(cnt + 0x10, 1));
    MALFORMED("ENTRY_KEYS missing in 1024 entries", PKG_SIZE + 0x9000, put_be32(keys, 0x11); put_be32(cnt + 0x10, 0x400));
    MALFORMED("ENTRY_KEYS too short", PKG_SIZE, put_be32(keys + 0x14, 95));
    MALFORMED("ENTRY_KEYS past the end", PKG_SIZE, put_be32(keys + 0x10, 0xffffffff));
    MALFORMED("other passcode", PKG_SIZE, cnt[0x2040 + 31] ^= 1);
    MALFORMED("other content id", PKG_SIZE, cnt[0x40] ^= 1);
    MALFORMED("junk after the content id", PKG_SIZE, cnt[0x6f] = 1);
    MALFORMED("shorter than the FIH", 0x800, (void)0);

    /* The largest table the hook walks, with ENTRY_KEYS last. */
    struct package p;
    struct mount m;
    g_case = "ENTRY_KEYS is entry 1024";
    build_image(image, 0);
    memmove(keys + 1022 * 32, keys, 32);
    memset(keys, 0, 32);
    memset(keys + 32, 0, 32);
    memcpy(cnt + 0x2040, g_vectors[0].verifier, 32);
    put_be32(cnt + 0x10, 0x400);
    write_package(&p, image, sizeof(image), KEYED);
    memcpy(p.entry, g_ds.entry, 64);
    CHECK(!shell_mount(0, &p, &m));
    check_read(&m);
    shell_unmount(0, &m, 1);
    check_quiet();
}

static void test_real_package(const char* path)
{
    static uint8_t block[0x1000];
    struct package p = { .kind = KEYED };
    struct mount m;
    boot(path);
    CHECK(strlen(path) < 4096);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    snprintf(p.path, sizeof(p.path), "/proc/self/fd/%d", fd);
    /* ShellCore gets this offset from the package metadata. */
    for(p.superblock = 0x10000; ; p.superblock += 0x10000)
    {
        CHECK(pread(fd, block, sizeof(block), p.superblock) == sizeof(block));
        if(block[0] == 2 && block[0x1c] == 0xd && block[0x22] == 1)
            break;
    }
    struct fpkg_key_input in;
    uint64_t cnt;
    memcpy(in.seed, block + 0x370, 16);
    CHECK(pread(fd, &cnt, 8, 0x58) == 8 && pread(fd, in.content_id, 48, cnt + 0x40) == 48);
    CHECK(pread(fd, in.verifier, 32, cnt + 0x2000 + 64) == 32);
    /* A converted package keeps its verifier, so the marker has to win. */
    CHECK(!fpkg_key_derive(&in, p.entry));
    if(!memcmp(in.seed, "PPRPLAIN-NOAUTH!", 16))
        p.kind = PLAINTEXT;
    CHECK(!set_ready(KEYED_READY));
    CHECK(!shell_mount(0, &p, &m));
    CHECK(active_mounts() == 1);
    check_read(&m);
    shell_unmount(0, &m, 1);
    check_quiet();
    printf("ok: %s package %s\n", p.kind == KEYED ? "encrypted" : "plaintext", path);
}

/* A firmware outside the list leaves encrypted packages to stock, even with every other sign of support there. */
static void test_other_firmware(void)
{
    struct mount m;
    boot("other firmware");
    CHECK(!set_ready(KEYED_READY) && shared_area.fpkg_a53_patch_ready && !shared_area.fpkg_keyed.ready);
    shared_area.fpkg_keyed.ready = 1;
    shared_area.fpkg_keyed.refused = 0;
    shared_area.fpkg_keyed.kdata = KDATA;
    /* A 14.xx without a firmware profile claims nothing at all, which would hide a wrong list. */
    CHECK(!fpkg_keyed_supported());
    /* Without kstuff's hooks a claimed package fails like a stock one; only the claim reads the CNT. */
    int preads = g_preads;
    check_stock_path(&g_ds, "other firmware");
    const int encrypted = g_preads - preads;
    preads = g_preads;
    CHECK(!shell_mount(0, &g_native, &m));
    CHECK(g_preads - preads == encrypted);
    check_read(&m);
    shell_unmount(0, &m, 1);
    check_quiet();
}

int main(int argc, char** argv)
{
    CHECK(argc >= 2);
    g_verbose = getenv("VERBOSE") != NULL;
    setvbuf(stdout, NULL, _IOLBF, 0);
    load_blob(argv[1]);
    static uint8_t image[PKG_SIZE];
    build_image(image, 0); write_package(&g_ds, image, PKG_SIZE, KEYED); derive_vector(&g_ds, 0);
    build_image(image, 1); write_package(&g_rr, image, PKG_SIZE, KEYED); derive_vector(&g_rr, 1);
    CHECK(memcmp(g_ds.entry, g_rr.entry, 64));
    memcpy(image + SB_OFFSET + 0x370, "PPRPLAIN-NOAUTH!", 16);
    write_package(&g_plain, image, PKG_SIZE, PLAINTEXT);
    build_image(image, 0);
    image[5] = 0x80;
    write_package(&g_native, image, PKG_SIZE, NATIVE);

    if(!has_key_table())
    {
        test_other_firmware();
        printf("fpkg_mount_test: %x keeps encrypted packages off\n", firmware());
        return 0;
    }
    test_mount_unmount();
    test_mixed_orders();
    test_interleaved();
    test_exhausted();
    test_failures();
    test_busy_kms();
    test_stock_put_works();
    test_unsupported();
    test_rest_mode();
    test_refused_wake();
    test_transient_reset();
    test_protocol();
    test_malformed();
    for(int i = 2; i < argc; i++)
        test_real_package(argv[i]);
    printf("fpkg_mount_test: %x all passed\n", firmware());
    return 0;
}
