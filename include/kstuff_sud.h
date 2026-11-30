#pragma once

#include <stdint.h>
#include <stddef.h>
#include <sys/syscall.h>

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

static inline uint64_t kstuff_sud_kekcall(uint64_t mode, uint64_t allow_start,
                                          uint64_t allow_len, uint64_t selector,
                                          uint64_t handler)
{
    register uint64_t r10 __asm__("r10") = 0;
    register uint64_t r8  __asm__("r8")  = selector;
    register uint64_t r9  __asm__("r9")  = handler;
    uint64_t rax = (uint64_t)SYS_getppid | ((uint64_t)KSTUFF_KEKCALL_SET_SUD << 32);
    __asm__ volatile(
        "syscall"
        : "+a"(rax)
        : "D"(mode), "S"(allow_start), "d"(allow_len), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return rax;
}

static inline int kstuff_sud_enable(const void *allow_start, size_t allow_len,
                                    volatile uint8_t *selector,
                                    kstuff_sud_handler_t handler)
{
    return (int)kstuff_sud_kekcall(KSTUFF_SUD_MODE_ON,
                                   (uintptr_t)allow_start,
                                   (uint64_t)allow_len,
                                   (uintptr_t)selector,
                                   (uintptr_t)handler);
}

static inline int kstuff_sud_disable(void)
{
    return (int)kstuff_sud_kekcall(KSTUFF_SUD_MODE_OFF, 0, 0, 0, 0);
}

static inline int kstuff_sud_query(void)
{
    return (int)kstuff_sud_kekcall(KSTUFF_SUD_MODE_QUERY, 0, 0, 0, 0);
}

__attribute__((noinline, naked))
static void kstuff_sud_resume(const struct kstuff_sud_context *ctx, uint64_t ret_val)
{
    __asm__ volatile(
        "movq %rsi, %rax\n\t"
        "movq 56(%rdi), %rbx\n\t"
        "movq 64(%rdi), %rbp\n\t"
        "movq 88(%rdi), %r12\n\t"
        "movq 96(%rdi), %r13\n\t"
        "movq 104(%rdi), %r14\n\t"
        "movq 112(%rdi), %r15\n\t"
        "movq 120(%rdi), %rcx\n\t"
        "movq 136(%rdi), %rsp\n\t"
        "jmpq *%rcx\n\t"
    );
}
