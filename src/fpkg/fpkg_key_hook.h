#ifndef FPKG_KEY_HOOK_H
#define FPKG_KEY_HOOK_H

/* A53 hook that loads the key of an encrypted FPKG read. Plain numbers, shared
 * with fpkg_key_hook.S. The image fills the start of the unused tail in front
 * of the runtime cave. */
#define FPKG_KEY_HOOK_VA        0x04e5dd08
#define FPKG_KEY_HOOK_QUEUE_OFF 0x48
#define FPKG_KEY_HOOK_WORDS     50

#ifndef __ASSEMBLER__
#include "fpkg-keytab.h"
#include "fpkg_patch.h"

extern const uint32_t fpkg_key_hook_image[FPKG_KEY_HOOK_WORDS];

/* The kernel side uses the same list. Kits stay off, because their A53 code was
 * never compared with a retail one. */
static inline int fpkg_has_key_hook(uint32_t firmware,
                                    enum fpkg_target_type target) {
    return target == FPKG_TARGET_RETAIL && !(firmware & 0xffffU) &&
           FPKG_KEYTAB_FIRMWARE_SUPPORTED(firmware >> 16);
}
#endif

#endif
