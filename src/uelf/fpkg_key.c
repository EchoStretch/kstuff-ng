#include <stddef.h>
#include <string.h>
#include "fpkg_key.h"
#include "fpu.h"
#include "sha256.h"
#include "sha3_256.h"

enum {
    PASSCODE_SIZE = 32,
};

_Static_assert(sizeof(struct fpkg_key_input) == 96, "fpkg_key_input must have no padding");

static int hmac_sha256_fpu_held(uint8_t out[UELF_SHA256_DIGEST_SIZE], const uint8_t key[32],
                                const uint8_t* data, size_t size)
{
    struct uelf_sha256_context ctx;
    uint8_t pad[64];
    uint8_t inner_hash[UELF_SHA256_DIGEST_SIZE];

    memset(pad, 0x36, sizeof(pad));
    for(size_t i = 0; i < 32; i++)
        pad[i] ^= key[i];
    uelf_sha256_init(&ctx);
    if(uelf_sha256_update(&ctx, pad, sizeof(pad))
    || uelf_sha256_update(&ctx, data, size)
    || uelf_sha256_final(&ctx, inner_hash))
        return -1;

    for(size_t i = 0; i < sizeof(pad); i++)
        pad[i] ^= 0x36 ^ 0x5c;
    uelf_sha256_init(&ctx);
    if(uelf_sha256_update(&ctx, pad, sizeof(pad))
    || uelf_sha256_update(&ctx, inner_hash, sizeof(inner_hash))
    || uelf_sha256_final(&ctx, out))
        return -1;
    return 0;
}

int fpkg_key_derive(const struct fpkg_key_input* input, uint8_t entry[64])
{
    static const uint8_t key_index[4] = {0, 0, 0, 1};
    uint8_t message[2 * SHA3_256_DIGEST_SIZE + PASSCODE_SIZE];
    uint8_t ekpfs[SHA3_256_DIGEST_SIZE];
    uint8_t verifier[SHA3_256_DIGEST_SIZE];
    uint8_t image_key[UELF_SHA256_DIGEST_SIZE];
    uint8_t seed_message[4 + sizeof(input->seed)] = {1};
    uint8_t keys[UELF_SHA256_DIGEST_SIZE]; /* Tweak key, then data key. */

    sha3_256(message, key_index, sizeof(key_index));
    sha3_256(message + SHA3_256_DIGEST_SIZE, input->content_id, sizeof(input->content_id));
    memset(message + 2 * SHA3_256_DIGEST_SIZE, '0', PASSCODE_SIZE);
    sha3_256(ekpfs, message, sizeof(message));
    sha3_256(verifier, ekpfs, sizeof(ekpfs));
    for(size_t i = 0; i < sizeof(verifier); i++)
        verifier[i] ^= ekpfs[i];
    if(memcmp(verifier, input->verifier, sizeof(verifier)))
        return -1;

    memcpy(seed_message + 4, input->seed, sizeof(input->seed));
    if(uelf_fpu_enter())
        return -1;
    int err = hmac_sha256_fpu_held(image_key, ekpfs, input->seed, sizeof(input->seed))
           || hmac_sha256_fpu_held(keys, image_key, seed_message, sizeof(seed_message));
    uelf_fpu_exit();
    if(err)
        return -1;

    /* The engine reads its slots in reverse byte order. */
    memset(entry, 0, 64);
    for(size_t i = 0; i < 16; i++)
    {
        entry[i] = keys[31 - i];
        entry[32 + i] = keys[15 - i];
    }
    return 0;
}
