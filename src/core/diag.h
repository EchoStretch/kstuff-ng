#pragma once
#include <unistd.h>

int r0gdb_rop_mode(void);

/* Quiet below 14.00 unless KSTUFF_DIAG_SLOW=1: another payload starting mid-load panics the console there, and logging makes the load slow enough to hit that. */
#if KSTUFF_DIAG_SLOW
#define LOAD_LOG(...) klog_printf(__VA_ARGS__)
#else
#define LOAD_LOG(...) do { if(r0gdb_rop_mode()) klog_printf(__VA_ARGS__); } while(0)
#endif

/* KSTUFF_DIAG_SLOW=1 pauses after each load marker so klog can flush it before a possible panic. */
#if KSTUFF_DIAG_SLOW
#define diag_settle(us) usleep(us)
#else
#define diag_settle(us) ((void)0)
#endif

/* Logs milliseconds since the first call and since the previous one. */
void load_stamp(const char* phase);
