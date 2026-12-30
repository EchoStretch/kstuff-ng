/* A53 patch for reads of encrypted FPKGs, linked at FPKG_KEY_HOOK_VA.
 * x8-x17 are free where mark and queue are entered. */
#include "fpkg-keytab.h"
#include "fpkg_key_hook.h"

#define HELPER       0x04e5b960
#define DECRYPT      0x04e57aa4
#define QUEUE_COPY   0x04e2b0b8
#define SET_TAG      0x04e566e4
/* The CMAC index that the plaintext cave takes as "do not check". */
#define CMAC_SKIP    0x7fe
/* Set in a marked read's AES index. Clear in every kernel index (up to 0x20e)
 * and in plaintext's 0x7ff. */
#define MARK_BIT     11
#define COPY_ENGINE  0xa
#define TAIL_END     0x04e5df00

.arch armv8-a
.section .text, "ax"
.balign 8
.global fpkg_key_hook_start
fpkg_key_hook_start:
#define STOCK(va) (fpkg_key_hook_start + ((va) - FPKG_KEY_HOOK_VA))

/* Entered from the end of the runtime cave with the read helper's arguments.
 * Every path goes on to that helper. */
mark:
    ldr w16, [sp, #0x20]
    cmp w16, #FPKG_KEYTAB_CMAC_ID
    b.ne .Lhelper
    ldr w16, [sp, #0x18]
    sub w16, w16, #FPKG_KEYTAB_FIRST_ID
    cmp w16, #(FPKG_KEYTAB_LAST_ID - FPKG_KEYTAB_FIRST_ID)
    b.hi .Lhelper
    tbnz w16, #0, .Lhelper
    /* A wrong x86 address panics the console. If the buffer is not where it is
     * expected, leave the read native, with its integrity check on. How the
     * engine takes the empty key slot is untested. */
    ldr x17, STOCK(FPKG_KEYTAB_A53_BASE_VA)
    mov x15, #FPKG_KEYTAB_A53_BASE_LOW
    movk x15, #(FPKG_KEYTAB_A53_BASE_HIGH >> 16), lsl #48
    cmp x17, x15
    b.ne .Lhelper
    orr w16, w16, #(1 << MARK_BIT)
    str w16, [sp, #0x18]
    mov w16, #CMAC_SKIP
    str w16, [sp, #0x20]
.Lhelper:
    b STOCK(HELPER)
.if (. - fpkg_key_hook_start) != FPKG_KEY_HOOK_QUEUE_OFF
.error "FPKG_KEY_HOOK_QUEUE_OFF is wrong"
.endif

/* Replaces the helper's call to the decrypt function: the read has passed every
 * space check by then, and nothing can be queued between copy and decrypt. */
queue:
    ldr w16, [sp, #8]
    tbz w16, #MARK_BIT, .Ldecrypt
    stp x2, x3, [sp, #-0x40]!
    stp x4, x5, [sp, #0x10]
    stp x6, x30, [sp, #0x20]
    str x0, [sp, #0x30]
    /* mark compared this address a moment ago, in the same call. */
    ldr x2, STOCK(FPKG_KEYTAB_A53_BASE_VA)
    ubfiz x16, x16, #5, #6            /* Even index offset: 64 bytes an entry. */
    add x2, x2, #(FPKG_KEYTAB_OFFSET & 0xff000)
    add x2, x2, #(FPKG_KEYTAB_OFFSET & 0xfff)
    add x2, x2, x16
    add x0, x0, #0x48
    mov w1, #FPKG_KEYTAB_ENTRY_SIZE
    mov w3, #FPKG_KEYTAB_PASID
    mov w4, #FPKG_KEYTAB_ENGINE_SLOT
    mov w5, wzr
    mov w6, #COPY_ENGINE
    bl STOCK(QUEUE_COPY)
    lsr w3, w0, #5                    /* Ring index of the copy. */
    ldr x0, [sp, #0x30]
    /* The read's own tag, so the error scan never drops another read's copy. */
    ldp x1, x4, [sp]
    mov w2, wzr
    bl STOCK(SET_TAG)
    ldrh w8, [x0, #0x12]
    add w8, w8, #1
    strh w8, [x0, #0x12]
    ldp x4, x5, [sp, #0x10]
    ldp x6, x30, [sp, #0x20]
    ldp x2, x3, [sp], #0x40
    /* The engine takes keys from 0x2000 + index * 32, slots from slot * 32. */
    mov w16, #(FPKG_KEYTAB_ENGINE_SLOT - 0x100)
    str w16, [sp, #8]
.Ldecrypt:
    b STOCK(DECRYPT)

.if (. - fpkg_key_hook_start) != FPKG_KEY_HOOK_WORDS * 4
.error "FPKG_KEY_HOOK_WORDS is wrong"
.endif
#if FPKG_KEY_HOOK_VA + FPKG_KEY_HOOK_WORDS * 4 > TAIL_END
#error "the key hook must end before the runtime cave"
#endif
#if (FPKG_KEYTAB_A53_BASE_LOW & 0xffff) || (FPKG_KEYTAB_A53_BASE_HIGH & 0xffff)
#error "the buffer address no longer fits the two moves in mark"
#endif
#if FPKG_KEYTAB_ENTRY_SIZE != 0x40 || (FPKG_KEYTAB_FIRST_ID & 1) || \
    FPKG_KEYTAB_LAST_ID != FPKG_KEYTAB_FIRST_ID + 2 * (FPKG_KEYTAB_ENTRIES - 1) || \
    FPKG_KEYTAB_LAST_ID - FPKG_KEYTAB_FIRST_ID > 0x3f
#error "queue finds an entry from the low six bits of the index offset"
#endif
.section .note.GNU-stack,"",@progbits
