#pragma once

#include <stdint.h>

enum {
    KSTUFF_KEKCALL_SET_SUD = 8,
    KSTUFF_SUD_MODE_OFF = 0,
    KSTUFF_SUD_MODE_ON = 1,
    KSTUFF_SUD_MODE_QUERY = 2,
};

struct kstuff_sud_context {
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rax;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rip;
    uint64_t rflags;
    uint64_t rsp;
};

int sud_set_dispatch(uint64_t td, uint64_t mode, uint64_t allow_start,
                     uint64_t allow_len, uint64_t selector, uint64_t handler);
int sud_query_thread(uint64_t td);
void sud_clear_thread(uint64_t td);
int try_dispatch_syscall_user(uint64_t* regs);
