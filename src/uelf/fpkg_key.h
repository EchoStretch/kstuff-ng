#pragma once
#include <stdint.h>

struct fpkg_key_input {
    uint8_t content_id[48]; /* Zero padded. */
    uint8_t verifier[32];
    uint8_t seed[16];
};

/* FPU: only the two HMACs after the passcode check need it (SHA-NI), and they
 * open their own uelf_fpu_enter window. So the call can yield, as
 * pfs_derive_fake_keys can, unless the caller already holds a window. */

/* 0 and a table entry, or -1 when the package does not use the default passcode,
 * or when the FPU or a hash failed. entry is written only on success. Nothing
 * here is secret: the package itself holds everything the key is made from. */
int fpkg_key_derive(const struct fpkg_key_input* input, uint8_t entry[64]);
