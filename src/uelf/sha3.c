#include <string.h>
#include "sha3.h"

/* Keccak-f[1600] for SHA3-256 (rate 136 bytes, domain suffix 0x06). */
static const uint64_t keccak_rc[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
    0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
    0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
    0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
    0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
    0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
    0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};

static const uint8_t keccak_rot[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

static inline uint64_t rotl64(uint64_t value, unsigned shift)
{
    return shift ? (value << shift) | (value >> (64 - shift)) : value;
}

static void keccak_f1600(uint64_t state[25])
{
    uint64_t c[5], d[5], b[25];
    for(int round = 0; round < 24; round++)
    {
        for(int x = 0; x < 5; x++)
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10]
                 ^ state[x + 15] ^ state[x + 20];
        for(int x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        for(int i = 0; i < 25; i++)
            state[i] ^= d[i % 5];
        for(int y = 0; y < 5; y++)
        {
            for(int x = 0; x < 5; x++)
            {
                const int dst_x = y;
                const int dst_y = (2 * x + 3 * y) % 5;
                b[dst_x + 5 * dst_y] = rotl64(state[x + 5 * y],
                                              keccak_rot[x + 5 * y]);
            }
        }
        for(int y = 0; y < 5; y++)
        {
            for(int x = 0; x < 5; x++)
            {
                const int base = y * 5;
                state[base + x] = b[base + x]
                                ^ (~b[base + (x + 1) % 5]
                                   & b[base + (x + 2) % 5]);
            }
        }
        state[0] ^= keccak_rc[round];
    }
}

static void keccak_absorb_block(uint64_t state[25], const uint8_t* block,
                                size_t size)
{
    for(size_t i = 0; i < size / 8; i++)
    {
        uint64_t lane = 0;
        for(int j = 0; j < 8; j++)
            lane |= (uint64_t)block[i * 8 + j] << (j * 8);
        state[i] ^= lane;
    }
    const size_t tail = size % 8;
    if(tail)
    {
        uint64_t lane = 0;
        for(size_t j = 0; j < tail; j++)
            lane |= (uint64_t)block[size - tail + j] << (j * 8);
        state[size / 8] ^= lane;
    }
}

void sha3_256(const uint8_t* data, size_t size, uint8_t out[32])
{
    enum { RATE = 136 };
    uint64_t state[25] = {0};
    while(size >= RATE)
    {
        keccak_absorb_block(state, data, RATE);
        keccak_f1600(state);
        data += RATE;
        size -= RATE;
    }
    uint8_t last[RATE];
    memset(last, 0, sizeof(last));
    if(size)
        memcpy(last, data, size);
    last[size] = 0x06;
    last[RATE - 1] |= 0x80;
    keccak_absorb_block(state, last, RATE);
    keccak_f1600(state);
    for(int i = 0; i < 4; i++)
    {
        for(int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(state[i] >> (j * 8));
    }
}
