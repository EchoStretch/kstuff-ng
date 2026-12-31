#ifndef KSTUFF_FPKG_FIH_H
#define KSTUFF_FPKG_FIH_H

#include <stdint.h>
#include <string.h>

/*
 * An entitlement-only ("unlocker") addcont package carries no user files: its
 * outer block count is 1 and the NAPS metadata sits at the minimal fixed offset
 * with minimal size, so the PFS holds only sce_sys metadata. Before the
 * encrypted-FPKG support these failed to mount (encrypted ac.pkg -> EICV) and
 * games consumed the entitlement alone; mounting them now exposes an empty
 * addcont that some titles (UE5 Silent Hill f / Townfall) dereference and crash
 * on (SIGSEGV at -16), while nothing of value is in the package. Detect them
 * from the plaintext FIH so the mount can be declined, restoring the working
 * fall-through. Signature validated against Silent Hill f's own klog geometry
 * (oblks:0x1, napsMetadataOffset[0x10000], Size[0x68]) and four local samples
 * (three entitlement-only, one with real content).
 */
static inline uint32_t fpkg_fih_load_u32(const uint8_t* p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static inline uint64_t fpkg_fih_load_u64(const uint8_t* p)
{
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static inline int fpkg_fih_entitlement_only(const uint8_t* fih)
{
    uint32_t oblks = fpkg_fih_load_u32(fih + 0x90);
    uint64_t naps_offset = fpkg_fih_load_u64(fih + 0xa0);
    uint64_t naps_size = fpkg_fih_load_u64(fih + 0xa8);
    return oblks == 1 && naps_offset == 0x10000 && naps_size == 0x68;
}

#endif
