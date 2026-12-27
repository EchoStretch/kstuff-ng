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

/* The barrier keeps the compiler from dropping a memset of dead memory. */
static void wipe(void* p, size_t size)
{
    memset(p, 0, size);
    asm volatile("" :: "r"(p) : "memory");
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
