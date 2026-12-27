#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    SHA3_256_RATE = 136,
    SHA3_256_DIGEST_SIZE = 32,
};

static inline void keccak_f1600(uint64_t a[25])
{
    static const uint64_t round_constants[24] = {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    };
    /* Rho and pi as one cycle over the lanes: rotation count and next lane. */
    static const uint8_t rotation[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static const uint8_t next_lane[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    for(size_t round = 0; round < 24; round++)
    {
        uint64_t c[5];
        for(size_t x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for(size_t x = 0; x < 5; x++)
        {
            uint64_t next = c[(x + 1) % 5];
            uint64_t d = c[(x + 4) % 5] ^ (next << 1 | next >> 63);
            for(size_t y = 0; y < 25; y += 5)
                a[y + x] ^= d;
        }

        uint64_t lane = a[1];
        for(size_t i = 0; i < 24; i++)
        {
            uint64_t moved = a[next_lane[i]];
            a[next_lane[i]] = lane << rotation[i] | lane >> (64 - rotation[i]);
            lane = moved;
        }

        for(size_t y = 0; y < 25; y += 5)
        {
            for(size_t x = 0; x < 5; x++)
                c[x] = a[y + x];
            for(size_t x = 0; x < 5; x++)
                a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
        }
        a[0] ^= round_constants[round];
    }
}

static inline void sha3_256(uint8_t out[SHA3_256_DIGEST_SIZE], const uint8_t* data, size_t size)
{
    uint64_t state[25] = {0};
    uint8_t* bytes = (uint8_t*)state;
    size_t used = 0;
    for(size_t i = 0; i < size; i++)
    {
        bytes[used++] ^= data[i];
        if(used == SHA3_256_RATE)
        {
            keccak_f1600(state);
            used = 0;
        }
    }
    bytes[used] ^= 0x06;
    bytes[SHA3_256_RATE - 1] ^= 0x80;
    keccak_f1600(state);
    memcpy(out, state, SHA3_256_DIGEST_SIZE);
    /* The permutation can be inverted, so a leftover state gives the input
     * back.  The barrier keeps the compiler from dropping this memset. */
    memset(state, 0, sizeof(state));
    asm volatile("" :: "r"(state) : "memory");
}
