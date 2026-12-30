#ifndef KSTUFF_FPKG_KEYTAB_H
#define KSTUFF_FPKG_KEYTAB_H

/* Keys of encrypted FPKGs, shared by the kernel side, the installer and the A53
 * patch. Plain numbers, because C, yasm and AArch64 assembly all use them. */

/* The table fills the unused end of the a53io driver's ring buffer, which the
 * crypto engine can already read. */
#define FPKG_KEYTAB_OFFSET          0x19a00
#define FPKG_KEYTAB_ENTRY_SIZE      0x40
#define FPKG_KEYTAB_ENTRIES         24

/* Entry i belongs to AES index FIRST_ID + 2 * i. The odd one stays unused,
 * because the kernel allocates and frees them in pairs. */
#define FPKG_KEYTAB_FIRST_ID        0x1c0
#define FPKG_KEYTAB_LAST_ID         0x1ee
/* The CMAC index that plaintext FPKGs already use: no integrity check. */
#define FPKG_KEYTAB_CMAC_ID         0xfe

/* Retail kernels whose key table layout is known. Listed one by one, because a
 * wrong address on an unlisted 14.xx kernel would panic it. */
#define FPKG_KEYTAB_FIRMWARE_SUPPORTED(fw) \
    ((fw) == 0x1400 || (fw) == 0x1410 || (fw) == 0x1420 || (fw) == 0x1422 \
     || (fw) == 0x1423 || (fw) == 0x1440 || (fw) == 0x1442)

/* Kernel data offsets of the buffer's globals, the same on all of them. RING_SIZE
 * is what the driver tells the A53 its rings use; the table starts behind it. */
#define FPKG_KEYTAB_KDATA_BUFFER_VA  0x18b0ae0
#define FPKG_KEYTAB_KDATA_BUFFER_BUS 0x18b0ae8
#define FPKG_KEYTAB_KDATA_RING_SIZE  0x18b0af0
#define FPKG_KEYTAB_KDATA_PASID      0x18b16d8

/* The A53's copy of the buffer address: PASID, memory type and bus address. */
#define FPKG_KEYTAB_A53_BASE_VA     0x04e28008
#define FPKG_KEYTAB_A53_BASE_LOW    0x10000000
#define FPKG_KEYTAB_A53_BASE_HIGH   0x00010000
#define FPKG_KEYTAB_PASID           1

/* Ordinary engine slots 14 and 15 hold the key while a read is decrypted. */
#define FPKG_KEYTAB_ENGINE_SLOT     14

#endif
