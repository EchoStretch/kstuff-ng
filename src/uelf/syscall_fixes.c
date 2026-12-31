#include <string.h>
#include "utils.h"
#include "shared_area.h"
#include "traps.h"
#include "klogk.h"
#include "syscall_fixes.h"

extern char mprotect_fix_start[];
extern char mprotect_fix_end[];
extern char doreti_iret[];
extern int intno;

static uint64_t dbgregs_for_syscall_fix[6] = {
    (uint64_t)mprotect_fix_start, (uint64_t)aslr_fix_start, 0, 0,
    0, 0x405,
};

/* application_on_exec_switched_vmspace copies appinfo bit 0x100 to vm_map
 * bit 0x4. Wire /app0/eboot.bin and /app0/eboot2.bin before removing execve hooks. */
static void fix_app_wire_flag(uint64_t* regs)
{
    uint64_t fw = FWVER;
    if(fw < 0x100 || fw > 0x1423)
        return;

    /* Derived from application_on_exec_switched_vmspace and _exec_self_imgact. */
    uint64_t proc_appinfo_offset = fw < 0x300 ? 0x500 :
                                   fw < 0x600 ? 0x538 :
                                   fw < 0x700 ? 0x560 :
                                   fw < 0x1000 ? 0x568 :
                                   fw < 0x1200 ? 0x570 : 0x578;
    uint64_t wire_flag_offset = fw < 0x105 ? 0xf4 :
                                fw < 0x200 ? 0xfc :
                                fw < 0x700 ? 0x108 :
                                fw < 0x800 ? 0x118 :
                                fw < 0x900 ? 0x120 : 0x140;

    uint64_t td, proc, imgp, imgp_proc, path_ptr, appinfo;
    uint16_t flags;
    char path[sizeof("/app0/eboot.bin")];
    if(fw < 0x300)
    {
        if(copy_u64_from_kernel(&imgp, regs[RBP] - 0x58))
            return;
    }
    else
        imgp = fw < 0x600 ? regs[R15] :
               fw < 0x700 ? regs[R13] :
               fw < 0x800 ? regs[R14] : regs[RBX];

    if(!imgp)
        return;
    if(copy_current_thread_from_pcpu_cached(&td) || !td
    || copy_u64_from_kernel(&proc, td + td_proc) || !proc
    || copy_u64_from_kernel(&imgp_proc, imgp) || imgp_proc != proc
    || copy_u64_from_kernel(&path_ptr, imgp + 0x78) || !path_ptr
    || copy_from_kernel(path, path_ptr, sizeof(path)))
        return;

    if(memcmp(path, "/app0/eboot.bin", sizeof(path)))
    {
        char terminator;
        /* The longer name needs one more byte; do not read past the shorter
         * name's terminator, which can be at the end of a mapped page. */
        if(memcmp(path, "/app0/eboot2.bin", sizeof(path))
        || copy_from_kernel(&terminator, path_ptr + sizeof(path), 1)
        || terminator)
            return;
    }

    if(copy_u64_from_kernel(&appinfo, proc + proc_appinfo_offset) || !appinfo
    || copy_u16_from_kernel(&flags, appinfo + wire_flag_offset))
        return;
    if(!(flags & 0x100))
        (void)copy_u16_to_kernel(appinfo + wire_flag_offset, flags | 0x100);
}

void handle_syscall_fix(uint64_t* regs)
{
    start_syscall_with_dbgregs(regs, dbgregs_for_syscall_fix);
}

int try_handle_syscall_fix_trap(uint64_t* regs)
{
    if(regs[RIP] == (uint64_t)mprotect_fix_start)
        regs[RIP] = (uint64_t)mprotect_fix_end;
    else if (regs[RIP] == (uint64_t) aslr_fix_start)
    {
        fix_app_wire_flag(regs);
        regs[RIP] = (uint64_t) aslr_fix_end;
    }
    else
        return 0;
    return 1;
}

/*
 * No-TF ASLR disable (0x400000) across 14.00-14.42.
 *
 * - 14.22-14.42 (sx mode): exec_self_imgact calls a helper taking
 *   "application lock" (kdata+0x2efdfd0) immediately before VOP_UNLOCK and the
 *   e_type == 0xfe10 ASLR check; its return address is aslr_fix_start - 0xed.
 *   We hijack that caller's return slot, run VOP_UNLOCK natively through
 *   doreti_iret for ET_SCE_DYNEXEC, populate [rbp-0xb0] = proc + 0x460, and
 *   resume at aslr_fix_end.
 *
 * - 14.00-14.20 (mtx mode): exec_self_imgact calls dynlib_obj_create taking
 *   "rtld stats lock" mtx before self_parse_phdrs (return address
 *   aslr_fix_start - 0x294).  We hijack that caller's return slot, store the
 *   allocated obj, run self_parse_phdrs natively through doreti_iret for
 *   ET_SCE_DYNEXEC, run the R+X/appcaps/bzero setup, and resume at
 *   aslr_fix_end.
 */
enum {
    ASLR_NOTF_APP_HELPER_RET_DELTA = -0xed,
    ASLR_NOTF_AFTER_VOP_DELTA = -0xd0,
    ASLR_NOTF_MTX_CALLER_RET_DELTA = -0x294,
    ASLR_NOTF_MTX_AFTER_PHDR_DELTA = -0x262,
    ASLR_NOTF_MTX_PHDR_OK_DELTA = -0x1cb,
    ASLR_NOTF_SX_GUARD = -0x30,
    ASLR_NOTF_SX_WAITERS = 0x6,
    ASLR_NOTF_EHDR_SLOT = -0x68,
    ASLR_NOTF_APPCAPS_SLOT = -0xb0,
    ASLR_NOTF_MTX_OBJ_SLOT = -0x60,
    ASLR_NOTF_MTX_APPCAPS_SLOT = -0xa8,
    ASLR_NOTF_MTX_ALIGN_SLOT = -0x58,
    ASLR_NOTF_MTX_FLAG70_SLOT = -0x70,
    ASLR_NOTF_MTX_PHDR_OUT_SLOT = -0x4c,
    ASLR_NOTF_IMGP_VP = 0x10,
    ASLR_NOTF_PROC_APPCAPS = 0x460,
    ASLR_NOTF_VOP_FLAGS = 0x80400,
    ASLR_NOTF_VOP_LINE = 0x5c9,
    ASLR_NOTF_RET_FRAME = 5 * sizeof(uint64_t),
    ASLR_NOTF_REARM_COOLDOWN = 1ull << 16,
};

static inline int aslr_notf_is_mtx(void)
{
    return FWVER < 0x1422;
}

static uint64_t* aslr_notf_word(void)
{
    uint64_t pa = __atomic_load_n(&shared_area.aslr_notf.word_pa, __ATOMIC_ACQUIRE);
    if(!pa)
    {
        uint64_t lock = __atomic_load_n(&shared_area.aslr_notf.lock, __ATOMIC_ACQUIRE);
        uint64_t limit;
        if(!lock || !virt2phys(lock + 0x18, &pa, &limit) || limit - pa < 8)
            return NULL;
        __atomic_store_n(&shared_area.aslr_notf.word_pa, pa, __ATOMIC_RELEASE);
    }
    return (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
}

static struct kstuff_aslr_notf_slot* aslr_notf_find_slot(uint64_t td, int create)
{
    for(size_t i = 0; i < SHARED_ASLR_NOTF_SLOTS; i++)
    {
        struct kstuff_aslr_notf_slot* slot = &shared_area.aslr_notf.slots[i];
        if(__atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            return slot;
    }
    if(!create)
        return NULL;
    for(size_t i = 0; i < SHARED_ASLR_NOTF_SLOTS; i++)
    {
        struct kstuff_aslr_notf_slot* slot = &shared_area.aslr_notf.slots[i];
        uint64_t empty = 0;
        if(__atomic_compare_exchange_n(&slot->td, &empty, td, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            __atomic_store_n(&slot->ret_slot, 0, __ATOMIC_RELEASE);
            return slot;
        }
    }
    return NULL;
}

static int aslr_notf_try_poison(void)
{
    uint64_t* word = aslr_notf_word();
    if(!word)
        return 0;
    uint64_t expected = aslr_notf_is_mtx() ? 4 : 1;
    return __atomic_compare_exchange_n(word, &expected, KSTUFF_ASLR_LOCK_POISON, 0,
                                         __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

static void aslr_notf_try_unpoison(int flagged_only)
{
    uint64_t* word = aslr_notf_word();
    if(!word)
        return;
    if(aslr_notf_is_mtx())
    {
        if(flagged_only)
            return;
        // __mtx_lock_sleep traps on [r14+0x400] before setting MTX_CONTESTED, so only exact poison is ever restored to MTX_UNOWNED (4).
        uint64_t expected = KSTUFF_ASLR_LOCK_POISON;
        (void)__atomic_compare_exchange_n(word, &expected, 4, 0,
                                          __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        return;
    }
    uint64_t old = __atomic_load_n(word, __ATOMIC_SEQ_CST);
    while((old & ~0xfull) == KSTUFF_ASLR_LOCK_POISON)
    {
        if(flagged_only && !(old & ASLR_NOTF_SX_WAITERS))
            return;
        uint64_t next = 1 | (old & ASLR_NOTF_SX_WAITERS);
        if(__atomic_compare_exchange_n(word, &old, next, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return;
    }
}

void aslr_notf_rearm(void)
{
    if(!__atomic_load_n(&shared_area.aslr_notf.lock, __ATOMIC_ACQUIRE))
        return;
    // Heal waiter-flagged poison even when armed==0 so blocked sx waiters are never stranded.
    aslr_notf_try_unpoison(1);
    if(!__atomic_load_n(&shared_area.aslr_notf.armed, __ATOMIC_ACQUIRE))
        return;
    uint64_t now = uelf_rdtsc();
    uint64_t last = __atomic_load_n(&shared_area.aslr_notf.restore_tsc, __ATOMIC_ACQUIRE);
    if(last && (now >= last ? now - last : last - now) < ASLR_NOTF_REARM_COOLDOWN)
        return;
    // Re-check armed after planting so a concurrent disarm to 0 cannot leave a stray poison behind.
    if(aslr_notf_try_poison()
    && !__atomic_load_n(&shared_area.aslr_notf.armed, __ATOMIC_SEQ_CST))
        aslr_notf_try_unpoison(0);
}

void handle_aslr_notf_execve(uint64_t* regs)
{
    if(!__atomic_load_n(&shared_area.aslr_notf.lock, __ATOMIC_ACQUIRE))
        return;
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td) || !td)
        return;
    if(aslr_notf_find_slot(td, 0))
        return;
    struct kstuff_aslr_notf_slot* slot = aslr_notf_find_slot(td, 1);
    if(!slot)
        return;
    __atomic_fetch_add(&shared_area.aslr_notf.armed, 1, __ATOMIC_ACQ_REL);
    if(start_syscall_with_exit_hook(regs, SYSCALL_EXIT_ASLR_DISARM))
    {
        if(__atomic_sub_fetch(&shared_area.aslr_notf.armed, 1, __ATOMIC_SEQ_CST) == 0)
            aslr_notf_try_unpoison(0);
        __atomic_store_n(&slot->ret_slot, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
        return;
    }
    __atomic_fetch_add(&shared_area.aslr_notf.arm_calls, 1, __ATOMIC_RELAXED);
    (void)aslr_notf_try_poison();
}

void aslr_notf_syscall_exit(uint64_t flags)
{
    if(!(flags & SYSCALL_EXIT_ASLR_DISARM))
        return;
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td) || !td)
        return;
    struct kstuff_aslr_notf_slot* slot = aslr_notf_find_slot(td, 0);
    if(!slot)
        return;
    if(__atomic_exchange_n(&slot->ret_slot, 0, __ATOMIC_ACQ_REL))
        __atomic_fetch_sub(&shared_area.aslr_notf.pending, 1, __ATOMIC_ACQ_REL);
    __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
    __atomic_fetch_add(&shared_area.aslr_notf.disarm_calls, 1, __ATOMIC_RELAXED);
    if(__atomic_sub_fetch(&shared_area.aslr_notf.armed, 1, __ATOMIC_SEQ_CST) == 0)
        aslr_notf_try_unpoison(0);
}

int try_handle_aslr_notf_gp(uint64_t* regs)
{
    if(intno != 13)
        return 0;
    int reg = -1;
    if(regs[R14] == KSTUFF_ASLR_LOCK_POISON)
        reg = R14;
    else if(regs[R13] == KSTUFF_ASLR_LOCK_POISON)
        reg = R13;
    else if(regs[RCX] == KSTUFF_ASLR_LOCK_POISON)
        reg = RCX;
    else
    {
        for(int i = 0; i <= R15; i++)
            if(regs[i] == KSTUFF_ASLR_LOCK_POISON)
                reg = i;
    }
    if(reg < 0)
        return 0;
    uint64_t lock = __atomic_load_n(&shared_area.aslr_notf.lock, __ATOMIC_ACQUIRE);
    uint64_t td;
    if(!lock || copy_current_thread_from_pcpu_cached(&td) || !td)
        return 0;
    // Stamp cooldown before clearing the poison so another CPU cannot immediately re-poison.
    __atomic_store_n(&shared_area.aslr_notf.restore_tsc, uelf_rdtsc() | 1, __ATOMIC_RELEASE);
    aslr_notf_try_unpoison(0);
    __atomic_fetch_add(&shared_area.aslr_notf.gp_hits, 1, __ATOMIC_RELAXED);
    regs[reg] = td;

    const int is_mtx = aslr_notf_is_mtx();
    if((is_mtx ? (regs[R13] != lock + 0x18) : (regs[RBX] != lock)) || regs[R12] != td)
        return 1;
    struct kstuff_aslr_notf_slot* slot = aslr_notf_find_slot(td, 0);
    if(!slot || __atomic_load_n(&slot->ret_slot, __ATOMIC_ACQUIRE))
        return 1;

    uint64_t saved[8];
    uint64_t guard;
    if(copy_from_kernel(saved, regs[RBP] + ASLR_NOTF_SX_GUARD, sizeof(saved))
    || kpeek64_checked(shared_area.aslr_notf.guard, &guard)
    || saved[0] != guard)
        return 1;

    uint64_t rbp_fn = saved[6];
    if((rbp_fn >> 48) != 0xffff || (rbp_fn & 7) || rbp_fn <= regs[RBP] || rbp_fn > UINT64_MAX - 8)
        return 1;

    uint64_t caller_ret;
    const uint64_t want_ret = (uint64_t)aslr_fix_start
                            + (is_mtx ? ASLR_NOTF_MTX_CALLER_RET_DELTA : ASLR_NOTF_APP_HELPER_RET_DELTA);
    if(kpeek64_checked(rbp_fn + 8, &caller_ret) || caller_ret != want_ret)
        return 1;

    if(copy_u64_to_kernel(rbp_fn + 8, KSTUFF_ASLR_RET_TAG))
        return 1;
    __atomic_store_n(&slot->ret_slot, rbp_fn + 8, __ATOMIC_RELEASE);
    __atomic_fetch_add(&shared_area.aslr_notf.pending, 1, __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&shared_area.aslr_notf.hijacks, 1, __ATOMIC_RELAXED);
    return 1;
}

int try_handle_aslr_notf_return(uint64_t* regs)
{
    if(intno != 13 || !__atomic_load_n(&shared_area.aslr_notf.pending, __ATOMIC_ACQUIRE))
        return 0;
    // AMD Zen 2 faults a non-canonical near-ret at the ret instruction itself (tag still at [RSP]); accept post-pop too.
    uint64_t tag, expected_slot;
    int pre_pop = 0;
    if(regs[RIP] == KSTUFF_ASLR_RET_TAG)
        expected_slot = ((regs[RSP] >> 48) == 0xffff && !(regs[RSP] & 7)) ? regs[RSP] - 8 : 0;
    else if((regs[RSP] >> 48) == 0xffff && !(regs[RSP] & 7)
         && !kpeek64_checked(regs[RSP], &tag) && tag == KSTUFF_ASLR_RET_TAG)
    {
        pre_pop = 1;
        expected_slot = regs[RSP];
    }
    else
        return 0;
    const int is_mtx = aslr_notf_is_mtx();
    const uint64_t real_ret = (uint64_t)aslr_fix_start
                            + (is_mtx ? ASLR_NOTF_MTX_CALLER_RET_DELTA : ASLR_NOTF_APP_HELPER_RET_DELTA);
    if(!expected_slot)
    {
        regs[RIP] = real_ret;
        return 1;
    }
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td) || !td)
    {
        if(!pre_pop)
            regs[RIP] = real_ret;
        return !pre_pop;
    }
    struct kstuff_aslr_notf_slot* slot = aslr_notf_find_slot(td, 0);
    if(!slot || !__atomic_compare_exchange_n(&slot->ret_slot, &expected_slot, 0, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        if(!pre_pop)
            regs[RIP] = real_ret;
        return !pre_pop;
    }
    __atomic_fetch_sub(&shared_area.aslr_notf.pending, 1, __ATOMIC_ACQ_REL);
    if(pre_pop)
        regs[RSP] += 8;

    if(is_mtx)
    {
        uint64_t obj = regs[RAX];
        uint64_t ehdr = regs[R15];
        uint16_t e_type, e_phnum;
        if(!obj || !ehdr || regs[R12] != ehdr + 0x40
        || copy_u16_from_kernel(&e_type, ehdr + 0x10) || e_type != 0xfe10
        || copy_u16_from_kernel(&e_phnum, ehdr + 0x38))
        {
            regs[RIP] = real_ret;
            return 1;
        }
        if(copy_u64_to_kernel(regs[RBX] + 0x150, obj)
        || copy_u64_to_kernel(regs[RBP] + ASLR_NOTF_MTX_OBJ_SLOT, obj)
        || copy_u16_to_kernel(regs[RBX] + 0x204, e_type))
        {
            regs[RIP] = real_ret;
            return 1;
        }
        const uint64_t frame[ASLR_NOTF_RET_FRAME / sizeof(uint64_t)] = {
            (uint64_t)doreti_iret,
            MKTRAP(TRAP_UTILS, ASLR_NOTF_TRAP_VOP_RETURN), 0, 0, td,
        };
        if(push_stack_checked(regs, frame, sizeof(frame)))
        {
            regs[RIP] = real_ret;
            return 1;
        }
        regs[RDI] = regs[R12];
        regs[RSI] = e_phnum;
        regs[RDX] = obj;
        regs[RCX] = regs[RBX] + 0x158;
        regs[R8] = regs[RBP] + ASLR_NOTF_MTX_PHDR_OUT_SLOT;
        regs[RIP] = shared_area.aslr_notf.vop_fn;
        return 1;
    }

    if((uint32_t)regs[RAX] != 0)
    {
        regs[RIP] = real_ret;
        return 1;
    }

    uint64_t ehdr, vp;
    uint16_t e_type;
    if(kpeek64_checked(regs[RBP] + ASLR_NOTF_EHDR_SLOT, &ehdr) || !ehdr
    || copy_u16_from_kernel(&e_type, ehdr + 0x10) || e_type != 0xfe10
    || kpeek64_checked(regs[RBX] + ASLR_NOTF_IMGP_VP, &vp) || !vp)
    {
        regs[RIP] = real_ret;
        return 1;
    }

    const uint64_t frame[ASLR_NOTF_RET_FRAME / sizeof(uint64_t)] = {
        (uint64_t)doreti_iret,
        MKTRAP(TRAP_UTILS, ASLR_NOTF_TRAP_VOP_RETURN), 0, 0, td,
    };
    if(push_stack_checked(regs, frame, sizeof(frame)))
    {
        regs[RIP] = real_ret;
        return 1;
    }
    regs[RDI] = vp;
    regs[RSI] = ASLR_NOTF_VOP_FLAGS;
    regs[RDX] = shared_area.aslr_notf.vop_str;
    regs[RCX] = ASLR_NOTF_VOP_LINE;
    regs[RIP] = shared_area.aslr_notf.vop_fn;
    return 1;
}

void aslr_notf_handle_vop_return(uint64_t* regs)
{
    regs[RSP] += 4 * sizeof(uint64_t);
    if(aslr_notf_is_mtx())
    {
        if((uint32_t)regs[RAX] != 0)
        {
            regs[RIP] = (uint64_t)aslr_fix_start + ASLR_NOTF_MTX_AFTER_PHDR_DELTA;
            return;
        }
        const uint64_t phdr_ok = (uint64_t)aslr_fix_start + ASLR_NOTF_MTX_PHDR_OK_DELTA;
        uint64_t proc = 0;
        uint32_t has_170 = 0;
        uint8_t c81 = 0;
        if(kpeek64_checked(regs[RBX], &proc) || !proc
        || copy_u32_from_kernel(&has_170, regs[RBX] + 0x170) || !has_170
        || copy_from_kernel(&c81, proc + 0xc81, 1))
        {
            regs[RIP] = phdr_ok;
            return;
        }
        if(c81 == 1)
        {
            uint16_t e_phnum = 0;
            if(copy_u16_from_kernel(&e_phnum, regs[R15] + 0x38) || e_phnum > 64)
            {
                regs[RIP] = phdr_ok;
                return;
            }
            for(uint16_t i = 0; i < e_phnum; i++)
            {
                uint32_t hdr[2];
                if(copy_from_kernel(hdr, regs[R15] + 0x40 + (uint64_t)i * 0x38, sizeof(hdr))
                || (hdr[0] == 1 && (hdr[1] & 5) == 5))
                {
                    regs[RIP] = phdr_ok;
                    return;
                }
            }
        }
        uint32_t flag70 = 0, mode = 0;
        uint8_t b210 = 0;
        uint64_t val58 = 0;
        if(copy_u32_from_kernel(&flag70, regs[RBP] + ASLR_NOTF_MTX_FLAG70_SLOT))
        {
            regs[RIP] = phdr_ok;
            return;
        }
        if(!flag70)
        {
            if(copy_u32_from_kernel(&mode, shared_area.aslr_notf.vop_str))
            {
                regs[RIP] = phdr_ok;
                return;
            }
            if(mode == 2 || mode == 3)
                val58 = 1;
            else if(mode == 0)
            {
                if(copy_from_kernel(&b210, regs[RBX] + 0x210, 1))
                {
                    regs[RIP] = phdr_ok;
                    return;
                }
                val58 = (b210 & 1) ? 1 : 0;
            }
        }
        uint8_t zeros[0x1c] = {0};
        if(copy_to_kernel(proc + 0xca0, zeros, sizeof(zeros))
        || copy_u64_to_kernel(regs[RBP] + ASLR_NOTF_MTX_ALIGN_SLOT, val58)
        || copy_u64_to_kernel(regs[RBP] + ASLR_NOTF_MTX_APPCAPS_SLOT, proc + ASLR_NOTF_PROC_APPCAPS)
        || copy_u64_to_kernel(regs[RBP] + ASLR_NOTF_EHDR_SLOT, regs[R15]))
        {
            regs[RIP] = phdr_ok;
            return;
        }
        regs[RIP] = (uint64_t)aslr_fix_end;
        __atomic_fetch_add(&shared_area.aslr_notf.applied, 1, __ATOMIC_RELAXED);
        KLOGK(KLOGK_ROUTINE, "ASLR 0x400000 proc=%lx", proc);
        return;
    }

    const uint64_t after_vop = (uint64_t)aslr_fix_start + ASLR_NOTF_AFTER_VOP_DELTA;
    regs[R15] = 0;
    regs[RAX] = 0;
    uint64_t proc = 0;
    if(kpeek64_checked(regs[RBX], &proc))
    {
        regs[RIP] = after_vop;
        return;
    }
    uint64_t appcaps = proc ? proc + ASLR_NOTF_PROC_APPCAPS : 0;
    if(copy_u64_to_kernel(regs[RBP] + ASLR_NOTF_APPCAPS_SLOT, appcaps))
    {
        regs[RIP] = after_vop;
        return;
    }
    regs[RIP] = (uint64_t)aslr_fix_end;
    __atomic_fetch_add(&shared_area.aslr_notf.applied, 1, __ATOMIC_RELAXED);
    KLOGK(KLOGK_ROUTINE, "ASLR 0x400000 proc=%lx", proc);
}
