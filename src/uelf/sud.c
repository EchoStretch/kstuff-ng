#include <sys/types.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include "sud.h"
#include "shared_area.h"
#include "structs.h"
#include "traps.h"
#include "utils.h"

extern char syscall_after[];
extern char p_sysent[];
extern char sysentvec[];

enum {
    SUD_USER_VA_LIMIT       = 0x0000800000000000ull,
    SUD_USER_VA_MIN         = 0x10000ull,
    SUD_EJUSTRETURN         = -2,
    SUD_PS5_R10_SENTINEL    = 0x515ca11ull,
    SUD_DYNLIB_ALLOW_OFF    = 0x14c,
};

/* Offset of proc->p_dynlib per firmware. Extend as additional firmwares are verified. */
static inline uint64_t sud_p_dynlib_offset(uint64_t fw)
{
    switch(fw)
    {
    case 0x1360:
        return 0x3e8;
    default:
        return 0;
    }
}

static inline void sud_lock(void)
{
    while(__atomic_exchange_n(&shared_area.sud_lock, 1, __ATOMIC_ACQUIRE))
        __asm__ volatile("pause");
}

static inline void sud_unlock(void)
{
    __atomic_store_n(&shared_area.sud_lock, 0, __ATOMIC_RELEASE);
}

static inline int is_valid_user_addr(uint64_t addr)
{
    return addr >= SUD_USER_VA_MIN && addr < SUD_USER_VA_LIMIT;
}

static inline uint64_t sud_resolve_td(uint64_t fallback_td)
{
    uint64_t cur_td = 0;
    if(!copy_current_thread_from_pcpu_cached(&cur_td) && cur_td)
        return cur_td;
    return fallback_td;
}

static inline uint64_t sud_resolve_proc(uint64_t td)
{
    uint64_t proc = 0;
    if(td && !kpeek64_checked(td + td_proc, &proc))
        return proc;
    return 0;
}

static inline int sud_resolve_pid(uint64_t proc, uint32_t *pid_out)
{
    uint32_t pid = 0;
    if(!proc || copy_u32_from_kernel(&pid, proc + p_pid))
        return 0;
    *pid_out = pid;
    return 1;
}

static inline void sud_clear_slot_locked(size_t i)
{
    shared_area.sud_slots[i].active = 0;
    shared_area.sud_slots[i].pid = 0;
    shared_area.sud_slots[i].td = 0;
    shared_area.sud_slots[i].proc = 0;
    __atomic_fetch_sub(&shared_area.sud_active_count, 1, __ATOMIC_RELAXED);
}

int sud_query_thread(uint64_t td)
{
    if(__atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return 0;

    td = sud_resolve_td(td);
    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    int have_pid = sud_resolve_pid(proc, &pid);
    int active = 0;
    sud_lock();
    for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
    {
        if(shared_area.sud_slots[i].active && shared_area.sud_slots[i].td == td)
        {
            if(have_pid && shared_area.sud_slots[i].proc == proc
            && shared_area.sud_slots[i].pid == pid)
                active = 1;
            else
                sud_clear_slot_locked(i);
            break;
        }
    }
    sud_unlock();
    return active;
}

int sud_set_dispatch(uint64_t td, uint64_t mode, uint64_t allow_start,
                     uint64_t allow_len, uint64_t selector, uint64_t handler)
{
    td = sud_resolve_td(td);
    if(mode == KSTUFF_SUD_MODE_OFF)
    {
        sud_clear_thread(td);
        return 0;
    }
    if(mode != KSTUFF_SUD_MODE_ON)
        return EINVAL;
    if(!is_valid_user_addr(handler))
        return EINVAL;
    if(allow_start >= SUD_USER_VA_LIMIT || allow_len > SUD_USER_VA_LIMIT - allow_start)
        return EINVAL;
    if(selector && !is_valid_user_addr(selector))
        return EINVAL;

    uint64_t dynlib_off = sud_p_dynlib_offset(FWVER);
    if(!dynlib_off)
        return ENOSYS;

    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    if(!proc || !sud_resolve_pid(proc, &pid))
        return EFAULT;

    uint64_t p_dynlib = 0;
    if(kpeek64_checked(proc + dynlib_off, &p_dynlib) || !p_dynlib)
        return EFAULT;

    /* Validate sysentvec before reserving a slot: refuse non-default
     * sysentvecs (e.g. PS4 processes or ShellCore). */
    uint64_t sud_sv = __atomic_load_n(&shared_area.sud_sysentvec, __ATOMIC_RELAXED);
    int need_sv_switch = 0;
    if(sud_sv)
    {
        uint64_t cur_sv = 0;
        if(kpeek64_checked(proc + (uint64_t)p_sysent, &cur_sv))
            return EFAULT;
        if(cur_sv != sud_sv)
        {
            if(cur_sv != (uint64_t)sysentvec)
                return EPERM;
            need_sv_switch = 1;
        }
    }

    uint64_t allow_end = allow_start + allow_len;
    int err = ENOMEM;

    sud_lock();
    size_t free_idx = SHARED_SUD_SLOTS;
    size_t match_idx = SHARED_SUD_SLOTS;
    for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
    {
        if(shared_area.sud_slots[i].active)
        {
            if(shared_area.sud_slots[i].td == td)
            {
                match_idx = i;
                break;
            }
        }
        else if(free_idx == SHARED_SUD_SLOTS)
        {
            free_idx = i;
        }
    }

    /* If the table is full, sweep stale slots whose thread/proc pointer was
     * freed or recycled by UMA after a signal kill or forced close (PS button). */
    if(match_idx == SHARED_SUD_SLOTS && free_idx == SHARED_SUD_SLOTS)
    {
        for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
        {
            if(shared_area.sud_slots[i].active)
            {
                uint64_t live_proc = 0;
                uint32_t live_pid = 0;
                if(kpeek64_checked(shared_area.sud_slots[i].td + td_proc, &live_proc)
                || live_proc != shared_area.sud_slots[i].proc
                || !sud_resolve_pid(live_proc, &live_pid)
                || live_pid != shared_area.sud_slots[i].pid)
                {
                    sud_clear_slot_locked(i);
                    if(free_idx == SHARED_SUD_SLOTS)
                        free_idx = i;
                }
            }
        }
    }

    size_t idx = (match_idx < SHARED_SUD_SLOTS) ? match_idx : free_idx;
    if(idx < SHARED_SUD_SLOTS)
    {
        int was_active = (shared_area.sud_slots[idx].active != 0);
        shared_area.sud_slots[idx].td = td;
        shared_area.sud_slots[idx].proc = proc;
        shared_area.sud_slots[idx].pid = pid;
        shared_area.sud_slots[idx].allow_start = allow_start;
        shared_area.sud_slots[idx].allow_end = allow_end;
        shared_area.sud_slots[idx].selector = selector;
        shared_area.sud_slots[idx].handler = handler;
        shared_area.sud_slots[idx].active = 1;
        if(!was_active)
            __atomic_fetch_add(&shared_area.sud_active_count, 1, __ATOMIC_RELAXED);
        err = 0;
    }
    sud_unlock();

    if(err)
        return err;

    /* Switch this process alone to the all-hooked SUD sysentvec and unlock
     * syscalls from outside libkernel (p_dynlib + 0x14c) only after the slot
     * is safely reserved. */
    if(need_sv_switch && copy_u64_to_kernel(proc + (uint64_t)p_sysent, sud_sv))
    {
        sud_clear_thread(td);
        return EFAULT;
    }
    if(copy_u32_to_kernel(p_dynlib + SUD_DYNLIB_ALLOW_OFF, 1))
    {
        sud_clear_thread(td);
        return EFAULT;
    }

    return 0;
}

void sud_clear_thread(uint64_t td)
{
    if(__atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return;

    td = sud_resolve_td(td);
    sud_lock();
    for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
    {
        if(shared_area.sud_slots[i].active && shared_area.sud_slots[i].td == td)
        {
            sud_clear_slot_locked(i);
            break;
        }
    }
    sud_unlock();
}

void sud_clear_proc(uint64_t td)
{
    if(__atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return;

    td = sud_resolve_td(td);
    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    int have_pid = sud_resolve_pid(proc, &pid);
    sud_lock();
    for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
    {
        if(shared_area.sud_slots[i].active
        && (shared_area.sud_slots[i].td == td
            || (proc && shared_area.sud_slots[i].proc == proc
                && (!have_pid || shared_area.sud_slots[i].pid == pid))))
        {
            sud_clear_slot_locked(i);
        }
    }
    sud_unlock();
}

int try_dispatch_syscall_user(uint64_t* regs)
{
    if(__atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return 0;

    uint64_t td = sud_resolve_td(regs[RDI]);
    uint64_t cur_proc = sud_resolve_proc(td);
    uint32_t cur_pid = 0;
    if(!cur_proc || !sud_resolve_pid(cur_proc, &cur_pid))
        return 0;

    struct kstuff_sud_slot slot;
    int found = 0;

    sud_lock();
    for(size_t i = 0; i < SHARED_SUD_SLOTS; i++)
    {
        if(shared_area.sud_slots[i].active && shared_area.sud_slots[i].td == td)
        {
            if(shared_area.sud_slots[i].proc == cur_proc
            && shared_area.sud_slots[i].pid == cur_pid)
            {
                slot = shared_area.sud_slots[i];
                found = 1;
            }
            else
            {
                /* Stale slot from a recycled td/proc UMA allocation; reclaim it. */
                sud_clear_slot_locked(i);
            }
            break;
        }
    }
    sud_unlock();

    if(!found)
        return 0;

    uint64_t frame = 0;
    if(kpeek64_checked(td + td_frame, &frame))
        return 0;

    uint64_t tf_rip = 0;
    if(copy_u64_from_kernel(&tf_rip, frame + iret_rip))
        return 0;

    if(tf_rip >= slot.allow_start && tf_rip < slot.allow_end)
        return 0;

    /* Never intercept SYS_sigreturn (417 / 0x1a1) from the kernel-mapped
     * userland sigcode trampoline (top of user VA, outside libkernel). */
    uint64_t tf_rax = 0;
    if(!copy_u64_from_kernel(&tf_rax, frame + iret_rax)
    && (uint32_t)tf_rax == 417
    && tf_rip >= 0x7e0000000ull && tf_rip < 0x800000000ull)
        return 0;

    if(slot.selector)
    {
        uint8_t sel = 0;
        if(copy_from_kernel(&sel, slot.selector, sizeof(sel)))
            return 0;
        if(sel == 0)
            return 0;
    }

    struct kstuff_sud_context ctx;
    if(copy_from_kernel(&ctx, frame, 15 * sizeof(uint64_t)))
        return 0;
    if(copy_u64_from_kernel(&ctx.rflags, frame + iret_eflags)
    || copy_u64_from_kernel(&ctx.rsp, frame + iret_rsp))
        return 0;
    ctx.rip = tf_rip;

    /* PS5 fast_syscall moves userland R10 (4th syscall arg) into tf_rcx and
     * writes the 0x515ca11 sentinel into tf_r10; restore standard x86-64 ABI. */
    if(ctx.r10 == SUD_PS5_R10_SENTINEL)
        ctx.r10 = ctx.rcx;

    if(!is_valid_user_addr(ctx.rsp))
        return 0;

    uint64_t ctx_addr = (ctx.rsp - 128 - sizeof(ctx)) & ~0xfull;
    uint64_t entry_rsp = ctx_addr - sizeof(uint64_t);
    if(entry_rsp < SUD_USER_VA_MIN || entry_rsp >= ctx.rsp)
        return 0;

    uint64_t p_pcb_flags = 0;
    uint32_t pcb_flags_val = 0;
    if(get_current_pcb_flags_ptr_checked(&p_pcb_flags)
    || copy_u32_from_kernel(&pcb_flags_val, p_pcb_flags))
        return 0;

    if(copy_to_kernel(ctx_addr, &ctx, sizeof(ctx))
    || copy_to_kernel(entry_rsp, &tf_rip, sizeof(tf_rip)))
        return 0;

    if(copy_u64_to_kernel(frame + iret_rdi, ctx_addr)
    || copy_u64_to_kernel(frame + iret_rip, slot.handler)
    || copy_u64_to_kernel(frame + iret_rsp, entry_rsp)
    || copy_u32_to_kernel(p_pcb_flags, pcb_flags_val | PCB_FULL_IRET))
        return 0;

    regs[RAX] = (uint64_t)(int64_t)SUD_EJUSTRETURN;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
    return 1;
}
