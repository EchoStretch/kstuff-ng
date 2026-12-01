#pragma once

#include <stdint.h>

/*
 * Syscall User Dispatch (SUD) ABI for kstuff-ng (kekcall #8).
 *
 * Userland invokes SYS_getppid through libkernel's syscall gate with:
 *   rax = SYS_getppid | ((uint64_t)KSTUFF_KEKCALL_SET_SUD << 32)
 *   rdi = mode (KSTUFF_SUD_MODE_OFF / ON / QUERY)
 *   rsi = allow_start (start of allowed syscall region, e.g. libkernel.sprx)
 *   rdx = allow_len   (length of allowed syscall region)
 *   r8  = selector    (userland volatile uint8_t* selector: 0=allow, 1=dispatch)
 *   r9  = handler     (userland trampoline entry point)
 *
 * On dispatch, kstuff redirects RIP to `handler` with:
 *   rdi = pointer to `struct kstuff_sud_context` pushed below the 128-byte red zone
 *   rsp = 16-byte aligned stack pointer below the context
 */

enum {
    KSTUFF_KEKCALL_SET_SUD = 8,
    KSTUFF_SUD_MODE_OFF    = 0,
    KSTUFF_SUD_MODE_ON     = 1,
    KSTUFF_SUD_MODE_QUERY  = 2,
};

struct kstuff_sud_context {
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rax;    /* syscall number */
    uint64_t rbx;
    uint64_t rbp;
    uint64_t r10;    /* 4th syscall argument (normalized from PS5 fast_syscall) */
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rip;    /* return address after syscall instruction */
    uint64_t rflags; /* saved userland RFLAGS */
    uint64_t rsp;    /* original userland RSP */
};

typedef void (*kstuff_sud_handler_t)(struct kstuff_sud_context *ctx);
