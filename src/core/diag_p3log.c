/* Diagnostic tee: keeps payload klog_printf lines in the kernel log while
 * mirroring them into kstuff_p3.log through the P3 file queue. The Makefile
 * renames klog_printf to fpkglog_printf in the main build only (-Dklog_printf);
 * the pragma below reaches back to the SDK crt implementation. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

#pragma push_macro("klog_printf")
#undef klog_printf
extern int klog_printf(const char *fmt, ...);

void p3_file_sink(const char *s, size_t n);

void fpkglog_printf(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if(n <= 0)
        return;
    if((size_t)n >= sizeof(line))
        n = sizeof(line) - 1;
#if KSTUFF_FSELF_P3
    p3_file_sink(line, (size_t)n);
#endif
    klog_printf("%s", line);
}
#pragma pop_macro("klog_printf")
