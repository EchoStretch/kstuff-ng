#include <stddef.h>
#include <string.h>
#include "fpkg_key.h"
#include "fpu.h"
#include "sha256.h"

enum {
    SHA3_256_RATE = 136,
    SHA3_256_DIGEST_SIZE = 32,
    PASSCODE_SIZE = 32,
};

_Static_assert(sizeof(struct fpkg_key_input) == 96, "fpkg_key_input must have no padding");

/* The barrier keeps the compiler from dropping a memset of dead memory. */
static void wipe(void* p, size_t size)
{
    memset(p, 0, size);
    asm volatile("" :: "r"(p) : "memory");
}

static void keccak_f1600(uint64_t a[25])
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

static void sha3_256(uint8_t out[SHA3_256_DIGEST_SIZE], const uint8_t* data, size_t size)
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
    /* The permutation can be inverted, so a leftover state gives the input back. */
    wipe(state, sizeof(state));
}

static int hmac_sha256_fpu_held(uint8_t out[UELF_SHA256_DIGEST_SIZE], const uint8_t key[32],
                                const uint8_t* data, size_t size)
{
    struct uelf_sha256_context ctx;
    uint8_t pad[64];
    uint8_t inner_hash[UELF_SHA256_DIGEST_SIZE];
    int err = -1;

    memset(pad, 0x36, sizeof(pad));
    for(size_t i = 0; i < 32; i++)
        pad[i] ^= key[i];
    uelf_sha256_init(&ctx);
    if(uelf_sha256_update(&ctx, pad, sizeof(pad))
    || uelf_sha256_update(&ctx, data, size)
    || uelf_sha256_final(&ctx, inner_hash))
        goto exit;

    for(size_t i = 0; i < sizeof(pad); i++)
        pad[i] ^= 0x36 ^ 0x5c;
    uelf_sha256_init(&ctx);
    if(uelf_sha256_update(&ctx, pad, sizeof(pad))
    || uelf_sha256_update(&ctx, inner_hash, sizeof(inner_hash))
    || uelf_sha256_final(&ctx, out))
        goto exit;
    err = 0;
exit:
    wipe(&ctx, sizeof(ctx));
    wipe(pad, sizeof(pad));
    wipe(inner_hash, sizeof(inner_hash));
    return err;
}

int fpkg_key_derive(const struct fpkg_key_input* input, uint8_t entry[64])
{
    static const uint8_t key_index[4] = {0, 0, 0, 1};
    struct {
        uint8_t message[2 * SHA3_256_DIGEST_SIZE + PASSCODE_SIZE];
        uint8_t ekpfs[SHA3_256_DIGEST_SIZE];
        uint8_t verifier[SHA3_256_DIGEST_SIZE];
        uint8_t image_key[UELF_SHA256_DIGEST_SIZE];
        uint8_t seed_message[4 + sizeof(input->seed)];
        uint8_t keys[UELF_SHA256_DIGEST_SIZE]; /* Tweak key, then data key. */
    } tmp;
    int err = -1;

    sha3_256(tmp.message, key_index, sizeof(key_index));
    sha3_256(tmp.message + SHA3_256_DIGEST_SIZE, input->content_id, sizeof(input->content_id));
    memset(tmp.message + 2 * SHA3_256_DIGEST_SIZE, '0', PASSCODE_SIZE);
    sha3_256(tmp.ekpfs, tmp.message, sizeof(tmp.message));
    sha3_256(tmp.verifier, tmp.ekpfs, sizeof(tmp.ekpfs));
    for(size_t i = 0; i < sizeof(tmp.verifier); i++)
        tmp.verifier[i] ^= tmp.ekpfs[i];
    if(memcmp(tmp.verifier, input->verifier, sizeof(tmp.verifier)))
        goto exit;

    memcpy(tmp.seed_message, (const uint8_t[4]){1, 0, 0, 0}, 4);
    memcpy(tmp.seed_message + 4, input->seed, sizeof(input->seed));
    if(uelf_fpu_enter())
        goto exit;
    err = hmac_sha256_fpu_held(tmp.image_key, tmp.ekpfs, input->seed, sizeof(input->seed));
    if(!err)
        err = hmac_sha256_fpu_held(tmp.keys, tmp.image_key, tmp.seed_message, sizeof(tmp.seed_message));
    uelf_fpu_exit();
    if(err)
        goto exit;

    /* The engine reads its slots in reverse byte order. */
    memset(entry, 0, 64);
    for(size_t i = 0; i < 16; i++)
    {
        entry[i] = tmp.keys[31 - i];
        entry[32 + i] = tmp.keys[15 - i];
    }
exit:
    wipe(&tmp, sizeof(tmp));
    return err;
}
