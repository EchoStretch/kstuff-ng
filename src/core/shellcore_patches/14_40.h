#ifndef SHELLCORE_PATCHES_14_40
#define SHELLCORE_PATCHES_14_40

// Derived from a retail PS5 14.40 decrypted SceShellCore.elf dump by unique
// instruction/cluster signature matching against 14_23.h.
// 30/33 patches matched uniquely at +0x90 relative to 14.23.
// 5 patches (VR, VR2, 0x251B83, 0x251CB1, 0xBCFD93) are left as TODO below.
// Note: This header alone is NOT a full 14.40 kstuff port (kernel .text offsets
// are still unverified due to XOM).

static struct shellcore_patch shellcore_patches_1440_retail[] = {
    // Code-cave trampoline cluster (+0x90 from 14.23)
    {0xD55093, "\x52\xeb\xdc", 3},
    {0xD55072, "\xe8\x19\xf8\xff\xff\x58\xc3", 7},
    {0xD54876, "\xe9\x06\x00\x00\x00", 5},
    {0xD54881, "\x31\xc0\x50\xe8\x07\x00\x00\x00\x58\xc3", 10},

    // Check bypasses (+0x90 from 14.23)
    {0x7D50AA, "\xeb\x04", 2},
    {0x36EB31, "\xeb\x04", 2},
    {0x36EF01, "\xeb\x04", 2},
    {0x7F90E3, "\xeb", 1},
    {0x7DE915, "\x90\xe9", 2},
    {0x7F988F, "\xeb", 1},
    {0x7FBB32, "\x9e\x01\x00\x00", 4},

    // TODO (unverified in 14.40): 14.23 0x251CB1 and 0x251B83 did not match at +0x90
    // {0x251CB1_TODO, "\xe8\xea\xed\x68\x00\x31\xc9\xff\xc1\xe9\xc4\xfe\xff\xff", 14},
    // {0x251B83_TODO, "\x83\xf8\x02\x0f\x43\xc1\xe9\xba\x08\x00\x00", 11},
    {0x2520AE, "\xe9\x8e\xfc\xff\xff", 5}, // +0x90 from 0x25201E (target needs verification with 0x251CB1_TODO)

    {0x81F6E0, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback (+0x90)

    // TODO (ambiguous in 14.40): nearest function prologues found at +0x10 (0x1841640 / 0x1845B70), unverified
    // {0x1841630_TODO, "\x31\xc0\xc3", 3}, // VR
    // {0x1845B60_TODO, "\x31\xc0\xc3", 3}, // VR2 Update bypass

    {0x69964A, "\x66\x90", 2}, // force getSceSysDirPath to take isDebuggerOrAppHomeLaunchedApp=1 path (+0x90)
    {0x820B3D, "\xeb\x42", 2}, // preserve supplied launch-context title ID (+0x90)
    {0xBF36FA, "\xeb", 1},     // fix trophies not unlocking in certain games (+0x90)

    // TODO (unverified in 14.40): 14.23 0xBCFD93 did not match at +0x90
    // {0xBCFD93_TODO, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks (+0x90 from 14.23)
    {0x6CB86D, "\xeb", 1}, // preLaunchCheck
    {0x6CBB02, "\xeb", 1}, // category check
    {0x6CBDC9, "\xeb", 1}, // workspace category check

    // Disc / PKG Installer cluster (+0x90 from 14.23)
    {0x366CF0, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x366D6A, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x366E6C, "\xeb", 1},     // PS4 PKG Installer Patch 1
    {0x366F40, "\xeb", 1},     // PS5 PKG Installer Patch 1
    {0x367161, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x367272, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2
    {0x36772A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x3677BD, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7D3408, "\xeb", 1},     // PS4 PKG Installer Patch 4
    {0x7D7172, "\xeb", 1},     // PS5 PKG Installer Patch 4
    {0x7DB780, "\x48\x31\xc0\xc3", 4}, // PKG Installer (+0x90)
};

static struct shellcore_patch shellcore_patches_1440_testkit[] = {
};

static struct shellcore_patch shellcore_patches_1440_devkit[] = {
};

#endif // SHELLCORE_PATCHES_14_40
