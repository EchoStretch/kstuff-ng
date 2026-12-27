#ifndef FPKG_KEY_HOOK_H
#define FPKG_KEY_HOOK_H

/* A53 hook that loads the key of an encrypted FPKG read, 14.00 only. Plain
 * numbers, shared with fpkg_key_hook.S. The image fills the start of the unused
 * tail in front of the runtime cave. */
#define FPKG_KEY_HOOK_FIRMWARE  0x14000000
#define FPKG_KEY_HOOK_VA        0x04e5dd08
#define FPKG_KEY_HOOK_QUEUE_OFF 0x48
#define FPKG_KEY_HOOK_WORDS     50

#ifndef __ASSEMBLER__
#include <stdint.h>
extern const uint32_t fpkg_key_hook_image[FPKG_KEY_HOOK_WORDS];
#endif

#endif
