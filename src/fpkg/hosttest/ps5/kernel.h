/* The parts of the SDK header that fpkg_manager.c uses, for its host test. */
#pragma once
#include <stddef.h>
#include <stdint.h>

extern const intptr_t KERNEL_ADDRESS_TEXT_BASE, KERNEL_ADDRESS_DATA_BASE;
extern const intptr_t KERNEL_ADDRESS_ALLPROC, KERNEL_ADDRESS_SECURITY_FLAGS;

uint32_t kernel_get_fw_version(void);
int kernel_copyin(const void *data, intptr_t address, size_t size);
int kernel_copyout(intptr_t address, void *data, size_t size);
int kernel_get_secflags(uint32_t *flags);
int kernel_set_secflags(uint32_t flags);
