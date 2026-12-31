#pragma once
#include <sys/types.h>

#define SYS_mdbg_call 573

extern char aslr_fix_start[];
extern char aslr_fix_end[];

enum { SYSCALL_EXIT_ASLR_DISARM = 4 };
enum { ASLR_NOTF_TRAP_VOP_RETURN = 2 };

void handle_syscall_fix(uint64_t* regs);
int try_handle_syscall_fix_trap(uint64_t* regs);

void handle_aslr_notf_execve(uint64_t* regs);
void aslr_notf_syscall_exit(uint64_t flags);
void aslr_notf_rearm(void);
int try_handle_aslr_notf_gp(uint64_t* regs);
int try_handle_aslr_notf_return(uint64_t* regs);
void aslr_notf_handle_vop_return(uint64_t* regs);
