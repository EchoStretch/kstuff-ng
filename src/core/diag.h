#pragma once
#include <unistd.h>

/* Quiet below 14.00: another payload starting mid-load panics the console there, and logging makes the load slow enough to hit that. */
#if KSTUFF_KELF_NO_TF
#define LOAD_LOG(...) klog_printf(__VA_ARGS__)
#else
#define LOAD_LOG(...) do { if(0) klog_printf(__VA_ARGS__); } while(0)
#endif

/* KSTUFF_DIAG_SLOW=1 pauses after each load marker so klog can flush it before a possible panic. */
#if KSTUFF_DIAG_SLOW
#define diag_settle(us) usleep(us)
#else
#define diag_settle(us) ((void)0)
#endif

/* Logs milliseconds since the first call and since the previous one. */
void load_stamp(const char* phase);
