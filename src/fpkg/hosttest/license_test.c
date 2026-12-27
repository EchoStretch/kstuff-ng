/* Host test: which installed packages get a license, and what the license
 * files look like afterwards.  With a directory argument it repairs a copy of
 * a console's files instead.
 * Run: make test-fpkg-license */
#include <ftw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if(!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while(0)

/* Every change to a file is a step.  Step g_fail_at fails; with g_stopped all
 * later ones do too, which is what a crash at that point leaves on disk. */
static unsigned g_step, g_fail_at;
static int g_stopped;
static int g_unsynced; /* written, but not synced yet */
static int g_renamed;  /* renamed, but no sync tried since */

static int step_fails(void)
{
    g_step++;
    return g_fail_at && (g_step == g_fail_at || (g_stopped && g_step > g_fail_at));
}

static ssize_t test_write(int fd, const void* data, size_t size)
{
    CHECK(!g_renamed);
    int fails = step_fails();
    ssize_t put = write(fd, data, fails ? size / 2 : size);
    g_unsynced = 1;
    return fails ? -1 : put;
}

static int test_fsync(int fd)
{
    g_renamed = 0;
    if(step_fails())
        return -1;
    g_unsynced = 0;
    return fsync(fd);
}

static int test_rename(const char* from, const char* to)
{
    CHECK(!g_unsynced);
    if(step_fails())
        return -1;
    g_renamed = 1;
    return rename(from, to);
}

static int test_unlink(const char* path)
{
    return step_fails() ? -1 : unlink(path);
}

#define write test_write
#define fsync test_fsync
#define rename test_rename
#define unlink test_unlink
#include "../fpkg_license.c"
#undef write
#undef fsync
#undef rename
#undef unlink

#define SERVICE "XX0000-TEST00000_00"
#define GAME SERVICE "-LICENSEVECTOR000"
#define DLC1 SERVICE "-LICENSEVECTOR001"
#define DLC2 SERVICE "-LICENSEVECTOR002"

static char g_root[64];
static int g_verbose;

int klog_printf(const char* format, ...)
{
    va_list args;
    if(!g_verbose)
        return 0;
    va_start(args, format);
    int result = vprintf(format, args);
    va_end(args);
    return result;
}

static const char* at(const char* path)
{
    static char full[4][256];
    static unsigned next;
    char* out = full[next++ % 4];
    snprintf(out, sizeof(full[0]), "%s%s", g_root, path);
    return out;
}

static void make_dirs(const char* path)
{
    char partial[256];
    snprintf(partial, sizeof(partial), "%s", at(path));
    for(char* p = partial + strlen(g_root) + 1; (p = strchr(p, '/')); p++)
    {
        *p = 0;
        CHECK(!mkdir(partial, 0770) || errno == EEXIST);
        *p = '/';
    }
}

static void put(const char* path, const void* data, size_t size)
{
    make_dirs(path);
    FILE* f = fopen(at(path), "wb");
    CHECK(f && fwrite(data, 1, size, f) == size && !fclose(f));
}

static struct buffer get(const char* path)
{
    struct buffer out = {0};
    CHECK(!read_file(at(path), 1 << 20, 1, &out));
    return out;
}

static int remove_one(const char* path, const struct stat* st, int type, struct FTW* ftw)
{
    (void)st; (void)type; (void)ftw;
    return remove(path);
}

static void reset(void)
{
    if(g_root[0])
        nftw(g_root, remove_one, 16, FTW_DEPTH | FTW_PHYS);
    strcpy(g_root, "/tmp/kstuff-license-XXXXXX");
    CHECK(mkdtemp(g_root));
    make_dirs("/user/license/");
}

static void make_rif(uint8_t rif[RIF_SIZE], const char* id)
{
    uint8_t digest[HASH_SIZE];
    for(size_t i = 0; i < RIF_SIZE; i++)
        rif[i] = (uint8_t)(i * 7 + id[CONTENT_ID_SIZE - 1]);
    memcpy(rif, "RIF", 4);
    memset(rif + RIF_CONTENT_ID, 0, CONTENT_ID_FIELD);
    memcpy(rif + RIF_CONTENT_ID, id, CONTENT_ID_SIZE);
    memcpy(rif + 0x50, "\x02\x00\x00\x0f\x00\x1b\x00\x00", 8); /* as in a real PS4 DLC license */
    sha256(digest, rif + RIF_CONTENT_ID, CONTENT_ID_FIELD);
    memcpy(rif + RIF_IV, digest, RIF_IV_SIZE);
}

enum { PS4, PS5 };
enum { TABLE = 0x200, LICENSE = 0x2000, PS5_CNT = 0x30000, PACKAGE_SIZE = PS5_CNT + 0x3000 };

static uint8_t g_package[PACKAGE_SIZE];

/* Builds a package in g_package and returns its CNT part. */
static uint8_t* make_package(int type, const char* id, const uint8_t plain[RIF_SIZE])
{
    static const uint8_t meta[2][CNT_ENTRY_SIZE] = {
        {0, 0, 0, 1, 0, 0, 0, 0, 0x40},
        {0, 0, 4, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0x30, 0, 0, 0, 0x20, 0, 0, 0, 4, 0},
    };
    struct package pkg = {.hash = type == PS5 ? sha3_256 : sha256};
    uint8_t* cnt = g_package + (type == PS5 ? PS5_CNT : 0);
    uint8_t iv_key[HASH_SIZE];
    br_aes_ct64_cbcenc_keys aes;

    memset(g_package, 0, sizeof(g_package));
    if(type == PS5)
    {
        const uint64_t offset = PS5_CNT;
        memcpy(g_package, "\x7f" "FIH", 4);
        memcpy(g_package + 0x58, &offset, sizeof(offset));
    }
    memcpy(cnt, "\x7f" "CNT", 4);
    cnt[0x13] = 2;
    cnt[0x1a] = TABLE >> 8;
    memcpy(cnt + 0x40, id, CONTENT_ID_SIZE);
    memcpy(cnt + TABLE, meta, sizeof(meta));
    memcpy(cnt + LICENSE, plain, RIF_SIZE);
    memcpy(pkg.content_id, id, CONTENT_ID_SIZE);
    entry_key(&pkg, meta[1], iv_key);
    br_aes_ct64_cbcenc_init(&aes, iv_key + 16, 16);
    br_aes_ct64_cbcenc_run(&aes, iv_key, cnt + LICENSE, RIF_SIZE);
    return cnt;
}

static void install(int type, const char* id, const char* path)
{
    uint8_t rif[RIF_SIZE];
    make_rif(rif, id);
    make_package(type, id, rif);
    put(path, g_package, sizeof(g_package));
}

static void check_licenses(const char* const* ids, uint32_t count)
{
    struct buffer index = get("/user/license/fake" SERVICE ".idx");
    struct buffer store = get("/user/license/fake" SERVICE ".rif");
    struct stat st;
    CHECK(index.size == 0x20 + count * 0x30 && store.size == (count + 1) * 0x400u);
    CHECK(!memcmp(index.data, "ridx", 4) && !memcmp(index.data + 4, &count, 4));
    CHECK(!memcmp(index.data + 8, "\1" SERVICE "\0\0\0\0", 24));
    CHECK(!memcmp(store.data, "rifa" SERVICE "\0", 24));
    for(uint32_t i = 0; i < count; i++)
    {
        uint8_t rif[RIF_SIZE];
        const uint64_t fields[4] = {(i + 1) * 0x400u, 0x400, 1, 0};
        make_rif(rif, ids[i]);
        CHECK(!memcmp(index.data + 0x20 + i * 0x30, ids[i] + LABEL_OFFSET, LABEL_SIZE));
        CHECK(!memcmp(index.data + 0x30 + i * 0x30, fields, sizeof(fields)));
        CHECK(!memcmp(store.data + (i + 1) * 0x400, rif, RIF_SIZE));
    }
    CHECK(!stat(at("/user/license/fake" SERVICE ".idx"), &st) && (st.st_mode & 0777) == 0770);
    CHECK(access(at("/user/license/kstuff.tmp"), F_OK));
    free(index.data);
    free(store.data);
}

static void check_no_license(void)
{
    CHECK(fpkg_license_repair(g_root) == 0);
    CHECK(access(at("/user/license/fake" SERVICE ".idx"), F_OK));
    CHECK(access(at("/user/license/fake" SERVICE ".rif"), F_OK));
}

/* Values from a separate Python version that matched licenses the console
 * stored for real PS4 and PS5 packages. */
static void test_entry_key(void)
{
    static const uint8_t meta[CNT_ENTRY_SIZE] = {
        0, 0, 4, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0x30, 0, 0, 0, 0x20, 0, 0, 0, 4, 0,
    };
    static const uint8_t ps4[HASH_SIZE] = {
        0xc3, 0xfe, 0xe6, 0xc9, 0x23, 0xd2, 0x11, 0x4b, 0xe0, 0xb4, 0xe4, 0x60, 0x63, 0x72, 0xba, 0x61,
        0x91, 0x2d, 0x1b, 0xf6, 0x0e, 0x22, 0x98, 0x28, 0x12, 0xda, 0x56, 0xb7, 0xbb, 0x0c, 0xaf, 0x22,
    };
    static const uint8_t ps5[HASH_SIZE] = {
        0x1f, 0xb4, 0xbd, 0x5a, 0x31, 0xef, 0x56, 0xe4, 0xcd, 0xb6, 0x93, 0x35, 0xe5, 0x43, 0x26, 0x68,
        0xe7, 0x6c, 0xb2, 0x28, 0x8e, 0xd5, 0x06, 0xed, 0x7a, 0x6d, 0x6c, 0xaf, 0xe1, 0x0f, 0x12, 0x84,
    };
    struct package pkg = {.hash = sha256, .content_id = GAME};
    uint8_t iv_key[HASH_SIZE];
    entry_key(&pkg, meta, iv_key);
    CHECK(!memcmp(iv_key, ps4, HASH_SIZE));
    pkg.hash = sha3_256;
    entry_key(&pkg, meta, iv_key);
    CHECK(!memcmp(iv_key, ps5, HASH_SIZE));
}

static void test_repair(int type)
{
    static const char* const ids[] = {GAME, DLC1, DLC2};
    static const char* const dlc_only[] = {DLC1};
    reset();
    install(type, GAME, "/user/app/TEST00000/app.pkg");
    install(type, DLC1, "/user/addcont/TEST00000/LICENSEVECTOR001/ac.pkg");
    CHECK(fpkg_license_repair(g_root) == 2);
    check_licenses(ids, 2);

    /* A second run changes nothing, and new DLC goes behind what is there. */
    struct stat before, after;
    CHECK(!stat(at("/user/license/fake" SERVICE ".rif"), &before));
    CHECK(fpkg_license_repair(g_root) == 0);
    CHECK(!stat(at("/user/license/fake" SERVICE ".rif"), &after) && before.st_ino == after.st_ino);
    install(type, DLC2, "/mnt/ext1/user/addcont/TEST00000/LICENSEVECTOR002/ac.pkg");
    CHECK(fpkg_license_repair(g_root) == 1);
    check_licenses(ids, 3);

    reset();
    install(type, DLC1, "/user/addcont/TEST00000/LICENSEVECTOR001/ac.pkg");
    CHECK(fpkg_license_repair(g_root) == 1);
    check_licenses(dlc_only, 1);
}

static void test_other_packages(int type)
{
    const char* path = "/user/app/TEST00000/app.pkg";
    uint8_t rif[RIF_SIZE];
    uint8_t* cnt;

    /* A license under another passcode, as in a retail package. */
    reset();
    make_rif(rif, GAME);
    cnt = make_package(type, GAME, rif);
    for(size_t i = 0; i < RIF_SIZE; i++)
        cnt[LICENSE + i] ^= 0x5a;
    put(path, g_package, sizeof(g_package));
    check_no_license();

    make_rif(rif, GAME);
    rif[RIF_TYPE] = 1; /* not a debug license */
    make_package(type, GAME, rif);
    put(path, g_package, sizeof(g_package));
    check_no_license();

    make_rif(rif, GAME);
    rif[RIF_IV] ^= 1;
    make_package(type, GAME, rif);
    put(path, g_package, sizeof(g_package));
    check_no_license();

    make_rif(rif, DLC1); /* a license for something else */
    make_package(type, GAME, rif);
    put(path, g_package, sizeof(g_package));
    check_no_license();

    /* Genuine in every way, but its ID would leave the license directory. */
    static const char escape[] = "../../XXXXXXXXX_00-LICENSEVECTOR000";
    char bad_id[CONTENT_ID_SIZE + 1] = "/";
    memcpy(bad_id + 1, escape, sizeof(escape));
    make_rif(rif, bad_id);
    make_package(type, bad_id, rif);
    put("/user/license/fake/keep", "", 0);
    put(path, g_package, sizeof(g_package));
    CHECK(fpkg_license_repair(g_root) == 0);
    CHECK(access(at("/user/XXXXXXXXX_00.idx"), F_OK) && access(at("/XXXXXXXXX_00.idx"), F_OK));

    make_rif(rif, GAME);
    cnt = make_package(type, GAME, rif);
    memset(cnt + 0x10, 0xff, 4); /* entry count */
    put(path, g_package, sizeof(g_package));
    check_no_license();

    cnt = make_package(type, GAME, rif);
    memset(cnt + 0x18, 0xff, 4); /* entry table past the end */
    put(path, g_package, sizeof(g_package));
    check_no_license();

    cnt = make_package(type, GAME, rif);
    memset(cnt + TABLE + CNT_ENTRY_SIZE + 16, 0xff, 4); /* license past the end */
    put(path, g_package, sizeof(g_package));
    check_no_license();

    make_package(type, GAME, rif);
    memset(g_package + 0x58, 0xff, 8); /* PS5: CNT offset */
    if(type == PS5)
    {
        put(path, g_package, sizeof(g_package));
        check_no_license();
    }

    make_package(type, GAME, rif);
    for(size_t size = 0; size < 0x300; size += 0x1f)
    {
        put(path, g_package, size);
        check_no_license();
    }
}

static void check_untouched(const char* name, const void* data, size_t size)
{
    struct buffer now = get(name);
    CHECK(now.size == size && !memcmp(now.data, data, size));
    free(now.data);
}

/* License files that do not look as expected stay as they are. */
static void test_unexpected_files(void)
{
    const char* idx = "/user/license/fake" SERVICE ".idx";
    const char* store = "/user/license/fake" SERVICE ".rif";
    reset();
    install(PS4, GAME, "/user/app/TEST00000/app.pkg");
    CHECK(fpkg_license_repair(g_root) == 1);
    struct buffer good_idx = get(idx), good_rif = get(store);
    install(PS4, DLC1, "/user/addcont/TEST00000/LICENSEVECTOR001/ac.pkg");

    put(idx, good_idx.data, good_idx.size - 1);
    CHECK(fpkg_license_repair(g_root) == 0);
    check_untouched(idx, good_idx.data, good_idx.size - 1);
    check_untouched(store, good_rif.data, good_rif.size);

    put(idx, good_idx.data, 0);
    CHECK(fpkg_license_repair(g_root) == 0);
    check_untouched(idx, good_idx.data, 0);

    /* An index that cannot be read is not a missing one. */
    const size_t huge_size = INDEX_HEADER_SIZE + (INDEX_MAX_ENTRIES + 1) * INDEX_ENTRY_SIZE;
    uint8_t* huge = calloc(1, huge_size);
    CHECK(huge);
    put(idx, huge, huge_size);
    CHECK(fpkg_license_repair(g_root) == 0);
    check_untouched(idx, huge, huge_size);
    check_untouched(store, good_rif.data, good_rif.size);
    free(huge);

    put(idx, good_idx.data, good_idx.size);
    put(store, good_rif.data, good_rif.size - 1);
    CHECK(fpkg_license_repair(g_root) == 0);
    check_untouched(idx, good_idx.data, good_idx.size);
    check_untouched(store, good_rif.data, good_rif.size - 1);

    CHECK(!unlink(at(store)));
    CHECK(fpkg_license_repair(g_root) == 0);
    check_untouched(idx, good_idx.data, good_idx.size);
    CHECK(access(at(store), F_OK));
    free(good_idx.data);
    free(good_rif.data);

    /* What a crash between the two writes leaves behind. */
    static const char* const ids[] = {GAME, DLC1};
    reset();
    install(PS4, GAME, "/user/app/TEST00000/app.pkg");
    CHECK(fpkg_license_repair(g_root) == 1 && !unlink(at(idx)));
    install(PS4, DLC1, "/user/addcont/TEST00000/LICENSEVECTOR001/ac.pkg");
    CHECK(fpkg_license_repair(g_root) == 2);
    check_licenses(ids, 2);
}

/* Whatever is listed has its license, and what was there before still is. */
static void check_consistent(uint32_t at_least)
{
    struct buffer index, store;
    uint32_t count = 0;
    if(!read_file(at("/user/license/fake" SERVICE ".idx"), 1 << 20, 1, &index))
    {
        store = get("/user/license/fake" SERVICE ".rif");
        CHECK(index_valid(&index, GAME) && store_valid(&store, GAME));
        memcpy(&count, index.data + 4, sizeof(count));
        CHECK(count <= 2 && store.size >= (count + 1) * (size_t)RIF_SIZE);
        for(uint32_t i = 0; i < count; i++)
        {
            uint8_t rif[RIF_SIZE];
            char id[CONTENT_ID_SIZE + 1] = SERVICE "-";
            const uint8_t* entry = index.data + INDEX_HEADER_SIZE + i * INDEX_ENTRY_SIZE;
            uint64_t offset = load_le64(entry + LABEL_SIZE);
            memcpy(id + LABEL_OFFSET, entry, LABEL_SIZE);
            make_rif(rif, id);
            CHECK(offset <= store.size - RIF_SIZE && !memcmp(store.data + offset, rif, RIF_SIZE));
        }
        free(index.data);
        free(store.data);
    }
    CHECK(count >= at_least);
}

/* Fails and stops the update at every step, for a new title and for one that
 * already has a license.  The next load has to finish the job. */
static void test_interrupted(int stopped, uint32_t existing)
{
    for(unsigned fail_at = 1;; fail_at++)
    {
        reset();
        install(PS5, GAME, "/user/app/TEST00000/app.pkg");
        if(existing)
            CHECK(fpkg_license_repair(g_root) == 1);
        install(PS5, DLC1, "/user/addcont/TEST00000/LICENSEVECTOR001/ac.pkg");

        g_step = 0;
        g_unsynced = 0;
        g_fail_at = fail_at;
        g_stopped = stopped;
        fpkg_license_repair(g_root);
        int reached = g_step >= fail_at;
        g_fail_at = 0;
        g_unsynced = 0;
        check_consistent(existing);
        if(!stopped && fail_at > 1 && reached)
            CHECK(access(at("/user/license/kstuff.tmp"), F_OK));

        fpkg_license_repair(g_root);
        check_consistent(2);
        if(!reached)
        {
            CHECK(fail_at > 6);
            return;
        }
    }
}

int main(int argc, char** argv)
{
    if(argc > 1)
    {
        g_verbose = 1;
        printf("added %u\n", fpkg_license_repair(argv[1]));
        return 0;
    }
    test_entry_key();
    test_repair(PS4);
    test_repair(PS5);
    test_other_packages(PS4);
    test_other_packages(PS5);
    test_unexpected_files();
    for(int stopped = 0; stopped < 2; stopped++)
        for(uint32_t existing = 0; existing < 2; existing++)
            test_interrupted(stopped, existing);
    nftw(g_root, remove_one, 16, FTW_DEPTH | FTW_PHYS);
    puts("license repair: ok");
    return 0;
}
