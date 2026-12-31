#ifndef SHELLCORE_PATCHES_14_23
#define SHELLCORE_PATCHES_14_23

static struct shellcore_patch shellcore_patches_1423_retail[] = {
    {0xD55003, "\x52\xeb\xdc", 3},
    {0xD54FE2, "\xe8\x19\xf8\xff\xff\x58\xc3", 7},
    {0xD547E6, "\xe9\x06\x00\x00\x00", 5},
    {0xD547F1, "\x31\xc0\x50\xe8\x07\x00\x00\x00\x58\xc3", 10},
    {0x7D501A, "\xeb\x04", 2},
    {0x36EAA1, "\xeb\x04", 2},
    {0x36EE71, "\xeb\x04", 2},
    {0x7F9053, "\xeb", 1}, // je 0x7F909B; preserve the preceding cmp/setne/store
    {0x7DE885, "\x90\xe9", 2},
    {0x7F97FF, "\xeb", 1},
    {0x7FBAA2, "\x9e\x01\x00\x00", 4},
    {0x251CB1, "\xe8\xea\xed\x68\x00\x31\xc9\xff\xc1\xe9\xc4\xfe\xff\xff", 14},
    {0x251B83, "\x83\xf8\x02\x0f\x43\xc1\xe9\xba\x08\x00\x00", 11}, // cmp eax, 2; cmovae eax, ecx; jmp 0x252448
    {0x25201E, "\xe9\x8e\xfc\xff\xff", 5},

    {0x81F650, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback

    // SetEndTime expiry bypass (launch-safe). NOP the single `jb` that returns
    // 0x80E9000F (expired), right after `mov eax,0x80E9000F`, so expired content
    // (an expired PS Plus entitlement shadowing an fPKG RIF) falls through into
    // the normal success path (mov eax,ebx) with endTime tracking intact.
    // Non-expired launches stay byte-identical, unlike the old blanket je->jmp
    // force which broke ShadowMount / normal launches on later firmwares.
    {0x80E3BA, "\x90\x90\x90\x90\x90\x90", 6},

    {0x1841630, "\x31\xc0\xc3", 3}, // VR
    {0x1845B60, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x6995BA, "\x66\x90", 2}, // force getSceSysDirPath to take isDebuggerOrAppHomeLaunchedApp=1 path, by ArkSama
    {0x820AAD, "\xeb\x42", 2}, // preserve supplied launch-context title ID; skip override to 0x820AF1
    {0xBF366A, "\xeb", 1}, // fix trophies not unlocking in certain games
    {0xBCFD93, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6CB7DD, "\xeb", 1}, // preLaunchCheck
    {0x6CBA72, "\xeb", 1}, // category check
    {0x6CBD39, "\xeb", 1}, // workspace category check

    {0x366C60, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x366CDA, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x366DDC, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x366EB0, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x3670D1, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x3671E2, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2: near jbe -> nop/jmp 0x3672D9
    {0x36769A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x36772D, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7D3378, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7D70E2, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7DB6F0, "\x48\x31\xc0\xc3", 4}, // PKG Installer

    // Launch gate: ignore trophy recovery/install failures (e.g. invalid or
    // encrypted TRP/UCP in a dumped FPKG). Otherwise ShellCore's trophyCheck()
    // aborts PrepareProcessLaunchPkg with 0x80a4000c (HDD_DATA_CORRUPTED).
    {0x7F9F1C, "\x31\xc0\x90\x90\x90\x90", 6}, // js -> xor eax,eax; nop4 (trophyCheck failure)
    {0x820F4B, "\x90\x90", 2}, // js -> nop2 (trophyInstall failure)
};

static struct shellcore_patch shellcore_patches_1423_testkit[] = {
    {0x83B200, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback
    {0x185E890, "\x31\xc0\xc3", 3}, // VR
    {0x1862DB0, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x6B282A, "\x66\x90", 2}, // getSceSysDirPath isDebuggerOrAppHomeLaunchedApp path
    {0x83C79D, "\xeb\x42", 2}, // launch-context title ID; skip override to 0x83c7e1
    {0xC0F6AA, "\xeb", 1}, // trophies
    {0xBEBD63, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6E4A0D, "\xeb", 1}, // preLaunchCheck
    {0x6E4CA2, "\xeb", 1}, // category check
    {0x6E4F69, "\xeb", 1}, // workspace category check

    {0x371A10, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x371A8A, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x371B8C, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x371C60, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x371E81, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x371F92, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2
    {0x37244A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x3724DD, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7EC4D8, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7F01B2, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7F4550, "\x48\x31\xc0\xc3", 4}, // PKG Installer
};

static struct shellcore_patch shellcore_patches_1423_devkit[] = {
    {0x83CC40, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback

    {0x1860330, "\x31\xc0\xc3", 3}, // VR
    {0x1864850, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x6B428A, "\x66\x90", 2}, // getSceSysDirPath isDebuggerOrAppHomeLaunchedApp path
    {0x83E1DD, "\xeb\x42", 2}, // launch-context title ID; skip override to 0x83E221
    {0xC1115A, "\xeb", 1}, // trophies
    {0xBED813, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6E646D, "\xeb", 1}, // preLaunchCheck
    {0x6E6702, "\xeb", 1}, // category check
    {0x6E69C9, "\xeb", 1}, // workspace category check

    {0x3733D0, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x37344A, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x37354C, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x373620, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x373841, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x373952, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2
    {0x373E0A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x373E9D, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7EDF18, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7F1BF2, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7F5F90, "\x48\x31\xc0\xc3", 4}, // PKG Installer
};

#endif // SHELLCORE_PATCHES_14_23
