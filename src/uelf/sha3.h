#pragma once

#include <stddef.h>
#include <stdint.h>

void sha3_256(const uint8_t* data, size_t size, uint8_t out[32]);
