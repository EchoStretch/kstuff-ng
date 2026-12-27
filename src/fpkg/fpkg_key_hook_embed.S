.section .rodata, "a", @progbits
.balign 8
.global fpkg_key_hook_image
fpkg_key_hook_image:
.incbin FPKG_KEY_HOOK_BIN
.section .note.GNU-stack,"",@progbits
