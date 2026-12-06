default rel

section .text

%ifidn __OUTPUT_FORMAT__, elf64
%define blocks32 esi
%else
%define blocks32 edx
%endif

extern sha256_ni_x1

global _sha256_ni_x1_zen2
_sha256_ni_x1_zen2:
        ; The C count is uint32_t, but sha256_ni_x1 uses the full register.
        mov     blocks32, blocks32
        mov     r10d, 0x4000
        jmp     sha256_ni_x1
