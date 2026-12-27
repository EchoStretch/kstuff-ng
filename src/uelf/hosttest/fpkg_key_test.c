/* Host test: SHA3-256 known answers and the key derivation of two real packages.
 * Needs a CPU with SHA-NI, as the real code does. Run: make test-fpkg-key */
#include "../fpkg_key.c"

#include <stdio.h>
#include <stdlib.h>

static unsigned long g_checks;

#define CHECK(condition)                                                     \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(condition)) {                                                  \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, __func__, \
                    #condition);                                             \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

/* Stands in for fpu.c and records how the window is used. */
static struct {
    unsigned enters, exits, hashes, hashes_outside;
    int held, fail_enter;
    unsigned fail_hash; /* Which SHA-256 call fails, counted from 1. */
} g_fpu;

int uelf_fpu_enter(void)
{
    g_fpu.enters++;
    if (g_fpu.fail_enter)
        return 1;
    g_fpu.held = 1;
    return 0;
}

void uelf_fpu_exit(void)
{
    g_fpu.exits++;
    g_fpu.held = 0;
}

int __real_isal_sha256_ctx_submit_single(ISAL_SHA256_HASH_CTX *ctx, const void *data, uint32_t size,
                                         ISAL_HASH_CTX_FLAG flags);
int __wrap_isal_sha256_ctx_submit_single(ISAL_SHA256_HASH_CTX *ctx, const void *data, uint32_t size,
                                         ISAL_HASH_CTX_FLAG flags);
int __wrap_isal_sha256_ctx_submit_single(ISAL_SHA256_HASH_CTX *ctx, const void *data, uint32_t size,
                                         ISAL_HASH_CTX_FLAG flags)
{
    g_fpu.hashes_outside += !g_fpu.held;
    if (++g_fpu.hashes == g_fpu.fail_hash)
        return 1;
    return __real_isal_sha256_ctx_submit_single(ctx, data, size, flags);
}

struct package {
    struct fpkg_key_input input;
    uint8_t data_key[16], tweak_key[16];
};

/* From ds-orig.pkg and rr-orig.pkg. The keys were derived with Python's hashlib and hmac, and
 * decrypt every outer block of both packages to its stored SHA3-256. */
static const struct package g_packages[2] = {
    {
        .input = {
            .content_id = "UP1482-PPSA06732_00-TMNTSRDLCPS50001",
            .verifier = {
                0x51, 0xb9, 0xab, 0x13, 0x89, 0xc7, 0x32, 0x3b, 0x2b, 0x6a, 0xf2, 0xef, 0x1d, 0x61, 0x03, 0xfe,
                0x03, 0xb6, 0x79, 0xa0, 0x2f, 0x49, 0x6a, 0x98, 0xa8, 0x01, 0xdf, 0x7f, 0xdc, 0x20, 0xe9, 0xbd,
            },
            .seed = {
                0xb0, 0xb4, 0x2c, 0xb6, 0xea, 0x16, 0x1c, 0xaa, 0x99, 0x34, 0xea, 0x75, 0x6d, 0xe5, 0x88, 0xb5,
            },
        },
        .data_key = {
            0xad, 0x96, 0x33, 0x49, 0x2e, 0x85, 0xda, 0xc5, 0x09, 0x9c, 0x17, 0xbe, 0xeb, 0xa1, 0xb6, 0x22,
        },
        .tweak_key = {
            0xda, 0x40, 0x25, 0xc7, 0xad, 0xe9, 0x4e, 0x63, 0x30, 0x53, 0xc6, 0xd3, 0x58, 0x85, 0xe5, 0x0c,
        },
    },
    {
        .input = {
            .content_id = "UP1482-PPSA06732_00-TMNTSRDLCPS50002",
            .verifier = {
                0xa0, 0xda, 0x81, 0x8f, 0x0c, 0x70, 0x6c, 0x67, 0x9e, 0x70, 0xb7, 0xaf, 0x64, 0x54, 0x7f, 0x39,
                0xa6, 0x15, 0x74, 0x1b, 0x15, 0x7c, 0x0a, 0x80, 0x95, 0xbf, 0x16, 0x95, 0xf4, 0xb5, 0xdc, 0x60,
            },
            .seed = {
                0xae, 0xbf, 0xfd, 0xe5, 0xfe, 0x79, 0x3b, 0x27, 0xc1, 0x68, 0x7f, 0x72, 0x3e, 0x67, 0x90, 0xce,
            },
        },
        .data_key = {
            0x84, 0x42, 0x96, 0xa1, 0xc7, 0x60, 0x55, 0x93, 0xba, 0x82, 0xef, 0xcf, 0x8d, 0x1d, 0x42, 0xf4,
        },
        .tweak_key = {
            0x86, 0x59, 0x8a, 0xa7, 0x56, 0x88, 0x3b, 0x8f, 0x1c, 0x48, 0x4e, 0x71, 0x69, 0x0e, 0x06, 0x69,
        },
    },
};

/* The first package's id with the second one's seed. */
static const uint8_t g_mixed_entry[64] = {
    0xd2, 0x3f, 0x15, 0x91, 0xa8, 0xf6, 0x38, 0x94, 0x98, 0x95, 0x7b, 0x50, 0x6e, 0x79, 0xe9, 0xeb,
    [32] = 0xf1, 0x32, 0xbc, 0x0b, 0xc7, 0x28, 0x9e, 0x68, 0x7f, 0x6b, 0x84, 0x9e, 0x57, 0x86, 0x8e, 0x3e,
};

/* What the first package would carry with a passcode of 32 '1' characters. */
static const uint8_t g_other_passcode_verifier[32] = {
    0x58, 0x25, 0x4a, 0x49, 0x4d, 0x3f, 0xe8, 0xe1, 0x92, 0xab, 0xd6, 0x4c, 0x81, 0x3d, 0xa6, 0x7b,
    0x6b, 0x61, 0xc6, 0x4f, 0xee, 0xdf, 0xcd, 0xde, 0x05, 0xe5, 0xb9, 0x05, 0xa5, 0xe4, 0x27, 0x17,
};

static void test_sha3(void)
{
    /* The first four are NIST's examples; the others sit around the 136-byte block. */
    static const struct {
        const char *text; /* NULL: 0xa3 repeated. */
        size_t size;
        const char *digest;
    } vectors[] = {
        {"", 0, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
        {"abc", 3, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
         "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"},
        {NULL, 200, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"},
        {NULL, 135, "d51927265ca4bf0cc8b4453387700918c03f8894e395ad437d4573f3be4d2c34"},
        {NULL, 136, "0adf6bfb359ae40019b67d8c49c361574b70242a6b752de6f9e0d426ca177f7a"},
        {NULL, 137, "e2fa06eaa22fe60106af67d5f6ea093fe58f07d2dcfb06d51057953f114849a7"},
        {NULL, 272, "c4742d97ad8ff950c0b5b078600ab1908c864c75b60f419e2d208dfc26a8ba11"},
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(*vectors); i++) {
        uint8_t digest[32];
        char hex[65];
        /* An exact allocation lets ASan see a read past the message. */
        uint8_t *message = malloc(vectors[i].size + !vectors[i].size);
        CHECK(message);
        if (vectors[i].text)
            memcpy(message, vectors[i].text, vectors[i].size);
        else
            memset(message, 0xa3, vectors[i].size);
        sha3_256(digest, message, vectors[i].size);
        free(message);
        for (size_t j = 0; j < sizeof(digest); j++)
            snprintf(hex + 2 * j, 3, "%02x", digest[j]);
        CHECK(!strcmp(hex, vectors[i].digest));
    }
}

/* Derives into a filled entry, so that any write to it on failure shows. */
static int derive(const struct fpkg_key_input *input, uint8_t entry[64])
{
    unsigned fail_hash = g_fpu.fail_hash;
    int fail_enter = g_fpu.fail_enter;
    memset(&g_fpu, 0, sizeof(g_fpu));
    g_fpu.fail_hash = fail_hash;
    g_fpu.fail_enter = fail_enter;
    memset(entry, 0xcc, 64);
    int err = fpkg_key_derive(input, entry);
    CHECK(!g_fpu.held);
    CHECK(!g_fpu.hashes_outside);
    return err;
}

static int untouched(const uint8_t entry[64])
{
    for (size_t i = 0; i < 64; i++)
        if (entry[i] != 0xcc)
            return 0;
    return 1;
}

static void check_rejected(const struct fpkg_key_input *input)
{
    uint8_t entry[64];
    CHECK(derive(input, entry) == -1);
    CHECK(untouched(entry));
    CHECK(!g_fpu.enters && !g_fpu.hashes);
}

static void test_packages(void)
{
    for (size_t p = 0; p < 2; p++) {
        uint8_t entry[64];
        CHECK(!derive(&g_packages[p].input, entry));
        CHECK(g_fpu.enters == 1 && g_fpu.exits == 1);
        for (size_t i = 0; i < 16; i++) {
            CHECK(entry[i] == g_packages[p].data_key[15 - i]);
            CHECK(entry[16 + i] == 0);
            CHECK(entry[32 + i] == g_packages[p].tweak_key[15 - i]);
            CHECK(entry[48 + i] == 0);
        }
    }
}

static void test_wrong_input(void)
{
    struct fpkg_key_input input = g_packages[0].input;
    for (size_t i = 0; i < sizeof(input.verifier); i++) {
        input.verifier[i] ^= 0x01;
        check_rejected(&input);
        input.verifier[i] ^= 0x01;
    }
    for (size_t i = 0; i < sizeof(input.content_id); i++) {
        input.content_id[i] ^= 0x80;
        check_rejected(&input);
        input.content_id[i] ^= 0x80;
    }

    memcpy(input.verifier, g_packages[1].input.verifier, sizeof(input.verifier));
    check_rejected(&input);
    memcpy(input.verifier, g_other_passcode_verifier, sizeof(input.verifier));
    check_rejected(&input);
    memset(input.verifier, 0, sizeof(input.verifier));
    check_rejected(&input);
}

/* The verifier does not cover the seed: a wrong one gives another key, not an error. */
static void test_wrong_seed(void)
{
    struct fpkg_key_input input = g_packages[0].input;
    uint8_t right[64], entry[64];
    CHECK(!derive(&input, right));

    memcpy(input.seed, g_packages[1].input.seed, sizeof(input.seed));
    CHECK(!derive(&input, entry));
    CHECK(!memcmp(entry, g_mixed_entry, sizeof(entry)));

    input = g_packages[0].input;
    for (size_t i = 0; i < sizeof(input.seed); i++) {
        input.seed[i] ^= 0x10;
        CHECK(!derive(&input, entry));
        CHECK(memcmp(entry, right, 16));
        CHECK(memcmp(entry + 32, right + 32, 16));
        input.seed[i] ^= 0x10;
    }
}

static void test_failures(void)
{
    uint8_t entry[64];
    g_fpu.fail_enter = 1;
    CHECK(derive(&g_packages[0].input, entry) == -1);
    CHECK(untouched(entry));
    CHECK(g_fpu.enters == 1 && !g_fpu.exits && !g_fpu.hashes);
    g_fpu.fail_enter = 0;

    CHECK(!derive(&g_packages[0].input, entry));
    unsigned hashes = g_fpu.hashes;
    CHECK(hashes);
    for (unsigned i = 1; i <= hashes; i++) {
        g_fpu.fail_hash = i;
        CHECK(derive(&g_packages[0].input, entry) == -1);
        CHECK(untouched(entry));
        CHECK(g_fpu.enters == 1 && g_fpu.exits == 1);
    }
    g_fpu.fail_hash = 0;
}

int main(void)
{
    test_sha3();
    test_packages();
    test_wrong_input();
    test_wrong_seed();
    test_failures();
    printf("fpkg_key: %lu checks passed\n", g_checks);
    return 0;
}
