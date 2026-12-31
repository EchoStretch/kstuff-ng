#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ps5/klog.h>
#include "BearSSL/inc/bearssl_block.h"
#include "BearSSL/inc/bearssl_hash.h"
#include "fpkg_license.h"
#include "sha3_256.h"

/* Licenses stay on the internal drive wherever the package is. */
#define LICENSE_DIR "/user/license"

enum {
    HASH_SIZE = 32,
    CONTENT_ID_SIZE = 36,
    CONTENT_ID_FIELD = 48,
    SERVICE_SIZE = 19, /* "UP0000-CUSA00000_00" */
    LABEL_OFFSET = 20,
    LABEL_SIZE = 16,

    CNT_HEADER_SIZE = 0x64,
    CNT_ENTRY_SIZE = 32,
    CNT_MAX_ENTRIES = 1024,
    CNT_ENTRY_LICENSE = 0x400,

    RIF_SIZE = 0x400,
    RIF_CONTENT_ID = 0x20,
    RIF_TYPE = 0x50,
    RIF_TYPE_DEBUG = 2,
    RIF_IV = 0x260,
    RIF_IV_SIZE = 16,

    INDEX_HEADER_SIZE = 0x20,
    INDEX_ENTRY_SIZE = 0x30,
    INDEX_MAX_ENTRIES = 4096,
    SERVICE_FIELD_INDEX = 9,
    SERVICE_FIELD_STORE = 4,

    PATH_SIZE = 1024,
};

struct package {
    int fd;
    uint64_t cnt;
    void (*hash)(uint8_t out[HASH_SIZE], const uint8_t* data, size_t size);
    uint8_t header[CNT_HEADER_SIZE];
    char content_id[CONTENT_ID_FIELD]; /* zero padded */
};

struct buffer {
    uint8_t* data;
    size_t size;
};

static uint32_t load_be32(const uint8_t* p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint64_t load_le64(const uint8_t* p)
{
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static void sha256(uint8_t out[HASH_SIZE], const uint8_t* data, size_t size)
{
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, data, size);
    br_sha256_out(&ctx, out);
}

static int read_at(int fd, uint64_t offset, void* out, size_t size)
{
    if(offset > INT64_MAX - size)
        return -1;
    for(size_t done = 0; done < size;)
    {
        ssize_t got = pread(fd, (uint8_t*)out + done, size - done, (off_t)(offset + done));
        if(got <= 0)
            return -1;
        done += (size_t)got;
    }
    return 0;
}

/* The service part of a content ID becomes a file name, so nothing but the
 * characters Sony uses may get through. */
static int content_id_valid(const uint8_t* id)
{
    for(size_t i = 0; i < CONTENT_ID_SIZE; i++)
    {
        int separator = i == 6 || i == SERVICE_SIZE ? '-' : i == 16 ? '_' : 0;
        if(separator ? id[i] != separator
                     : !((id[i] >= 'A' && id[i] <= 'Z') || (id[i] >= '0' && id[i] <= '9')))
            return 0;
    }
    return 1;
}

static int package_open(struct package* pkg, const char* path)
{
    uint8_t head[0x60];
    pkg->fd = open(path, O_RDONLY);
    if(pkg->fd < 0)
        return -1;
    if(read_at(pkg->fd, 0, head, sizeof(head)))
        goto fail;
    if(!memcmp(head, "\x7f" "FIH", 4))
    {
        pkg->cnt = load_le64(head + 0x58);
        pkg->hash = sha3_256;
    }
    else
    {
        pkg->cnt = 0;
        pkg->hash = sha256;
    }
    if(read_at(pkg->fd, pkg->cnt, pkg->header, sizeof(pkg->header))
    || memcmp(pkg->header, "\x7f" "CNT", 4) || !content_id_valid(pkg->header + 0x40))
        goto fail;
    memset(pkg->content_id, 0, sizeof(pkg->content_id));
    memcpy(pkg->content_id, pkg->header + 0x40, CONTENT_ID_SIZE);
    return 0;

fail:
    close(pkg->fd);
    return -1;
}

/* An entry is encrypted with a key made from the package's passcode, which is
 * 32 zeros in an FPKG. */
static void entry_key(const struct package* pkg, const uint8_t meta[CNT_ENTRY_SIZE],
                      uint8_t iv_key[HASH_SIZE])
{
    uint8_t index[4] = {0, 0, 0, (load_be32(meta + 12) >> 12) & 0xf};
    uint8_t seed[HASH_SIZE * 2 + 32], data[CNT_ENTRY_SIZE + HASH_SIZE];
    pkg->hash(seed, index, sizeof(index));
    pkg->hash(seed + HASH_SIZE, (const uint8_t*)pkg->content_id, CONTENT_ID_FIELD);
    memset(seed + HASH_SIZE * 2, '0', 32);
    memcpy(data, meta, CNT_ENTRY_SIZE);
    pkg->hash(data + CNT_ENTRY_SIZE, seed, sizeof(seed));
    pkg->hash(iv_key, data, sizeof(data));
}

/* The test npdrm.c uses to tell a fake license from a real one, and the
 * license has to be for this package. */
static int rif_is_fake(const struct package* pkg, const uint8_t rif[RIF_SIZE])
{
    uint8_t digest[HASH_SIZE];
    sha256(digest, rif + RIF_CONTENT_ID, CONTENT_ID_FIELD);
    return !memcmp(rif, "RIF", 4)
        && !memcmp(rif + RIF_CONTENT_ID, pkg->content_id, CONTENT_ID_FIELD)
        && rif[RIF_TYPE] == RIF_TYPE_DEBUG && rif[RIF_TYPE + 1] == 0
        && !memcmp(rif + RIF_IV, digest, RIF_IV_SIZE);
}

static int package_read_fake_rif(const struct package* pkg, uint8_t rif[RIF_SIZE])
{
    uint32_t count = load_be32(pkg->header + 0x10);
    uint32_t table = load_be32(pkg->header + 0x18);
    if(count > CNT_MAX_ENTRIES)
        return -1;
    for(uint32_t i = 0; i < count; i++)
    {
        uint8_t meta[CNT_ENTRY_SIZE], iv_key[HASH_SIZE];
        if(read_at(pkg->fd, pkg->cnt + table + (uint64_t)i * CNT_ENTRY_SIZE, meta, sizeof(meta)))
            return -1;
        if(load_be32(meta) != CNT_ENTRY_LICENSE)
            continue;
        if(load_be32(meta + 20) != RIF_SIZE
        || read_at(pkg->fd, pkg->cnt + load_be32(meta + 16), rif, RIF_SIZE))
            return -1;
        entry_key(pkg, meta, iv_key);
        br_aes_ct64_cbcdec_keys aes;
        br_aes_ct64_cbcdec_init(&aes, iv_key + 16, 16);
        br_aes_ct64_cbcdec_run(&aes, iv_key, rif, RIF_SIZE);
        return rif_is_fake(pkg, rif) ? 0 : -1;
    }
    return -1;
}

/* Leaves room for extra bytes after the content.  Returns 1 if there is no such
 * file and -1 on any other error; the caller frees out->data in every case. */
static int read_file(const char* path, size_t max, size_t extra, struct buffer* out)
{
    struct stat st;
    int result = -1;
    int fd = open(path, O_RDONLY);
    if(fd < 0)
        return errno == ENOENT ? 1 : -1;
    if(!fstat(fd, &st) && (uint64_t)st.st_size <= max)
    {
        out->size = (size_t)st.st_size;
        out->data = malloc(out->size + extra);
        if(out->data)
            result = read_at(fd, 0, out->data, out->size);
    }
    close(fd);
    return result;
}

/* Replaces the file in one step, so a crash leaves the old or the new one.
 * Syncing the directory keeps a later replacement from reaching the disk first. */
static int write_file(const char* path, const struct buffer* content)
{
    static const char tmp[] = LICENSE_DIR "/kstuff.tmp";
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0770);
    if(fd < 0)
        return -1;
    size_t done = 0;
    while(done < content->size)
    {
        ssize_t put = write(fd, content->data + done, content->size - done);
        if(put <= 0)
        {
            if(put == 0)
                errno = EIO;
            break;
        }
        done += (size_t)put;
    }
    int failed = done != content->size || fchmod(fd, 0770) || fsync(fd);
    int saved_errno = failed ? errno : 0;
    if(close(fd) != 0)
    {
        if(!failed)
            saved_errno = errno;
        failed = 1;
    }
    if(failed || rename(tmp, path))
    {
        if(!failed)
            saved_errno = errno;
        unlink(tmp);
        errno = saved_errno;
        return -1;
    }
    /* The store must be durable before the index names it: a real dir-sync error fails the write so
       the caller does not write an index pointing at a store that may not survive a cut. A filesystem
       that does not support directory fsync (EINVAL/ENOTSUP) is not such a failure: the rename landed. */
    fd = open(LICENSE_DIR, O_RDONLY | O_DIRECTORY);
    if(fd < 0)
        return -1;
    int dir_failed = 0;
    int dir_errno = 0;
    if(fsync(fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP)
    {
        dir_failed = 1;
        dir_errno = errno;
    }
    if(close(fd) != 0)
    {
        if(!dir_failed)
            dir_errno = errno;
        dir_failed = 1;
    }
    if(dir_failed)
    {
        errno = dir_errno;
        return -1;
    }
    return 0;
}

static void header_init(struct buffer* file, size_t size, const char* magic,
                        size_t service_offset, const char* content_id)
{
    memset(file->data, 0, size);
    memcpy(file->data, magic, 4);
    memcpy(file->data + service_offset, content_id, SERVICE_SIZE);
    file->size = size;
}

static int index_valid(const struct buffer* index, const char* content_id)
{
    uint32_t count;
    if(index->size < INDEX_HEADER_SIZE)
        return 0;
    memcpy(&count, index->data + 4, sizeof(count));
    return !memcmp(index->data, "ridx", 4) && count <= INDEX_MAX_ENTRIES
        && index->size == INDEX_HEADER_SIZE + (size_t)count * INDEX_ENTRY_SIZE
        && index->data[8] == 1
        && !memcmp(index->data + SERVICE_FIELD_INDEX, content_id, SERVICE_SIZE);
}

static int index_contains(const struct buffer* index, const char* label)
{
    for(size_t at = INDEX_HEADER_SIZE; at < index->size; at += INDEX_ENTRY_SIZE)
        if(!memcmp(index->data + at, label, LABEL_SIZE))
            return 1;
    return 0;
}

static int store_valid(const struct buffer* store, const char* content_id)
{
    return store->size >= RIF_SIZE && store->size % RIF_SIZE == 0
        && !memcmp(store->data, "rifa", 4)
        && !memcmp(store->data + SERVICE_FIELD_STORE, content_id, SERVICE_SIZE);
}

static int index_append(struct buffer* index, const char* label, uint64_t offset)
{
    const uint64_t fields[4] = {offset, RIF_SIZE, 1, 0};
    uint32_t count;
    memcpy(&count, index->data + 4, sizeof(count));
    if(count >= INDEX_MAX_ENTRIES)
        return 0;
    memcpy(index->data + index->size, label, LABEL_SIZE);
    memcpy(index->data + index->size + LABEL_SIZE, fields, sizeof(fields));
    index->size += INDEX_ENTRY_SIZE;
    count++;
    memcpy(index->data + 4, &count, sizeof(count));
    return 1;
}

/* Returns 1 if the package's license was added, 0 if there is nothing to do. */
static int repair_package(const char* path)
{
    const size_t index_max = INDEX_HEADER_SIZE + (size_t)INDEX_MAX_ENTRIES * INDEX_ENTRY_SIZE;
    const size_t store_max = (size_t)(INDEX_MAX_ENTRIES + 1) * RIF_SIZE;
    char index_path[64], store_path[64];
    struct buffer index = {0}, store = {0};
    struct package pkg;
    uint8_t rif[RIF_SIZE];
    int result = 0;

    if(package_open(&pkg, path))
        return 0;
    const char* label = pkg.content_id + LABEL_OFFSET;
    snprintf(index_path, sizeof(index_path), LICENSE_DIR "/fake%.*s.idx", SERVICE_SIZE, pkg.content_id);
    snprintf(store_path, sizeof(store_path), LICENSE_DIR "/fake%.*s.rif", SERVICE_SIZE, pkg.content_id);

    const int index_error = read_file(index_path, index_max, INDEX_ENTRY_SIZE, &index);
    const int index_usable = !index_error && index_valid(&index, pkg.content_id);
    if(index_usable && index_contains(&index, label))
        goto out;
    if(package_read_fake_rif(&pkg, rif))
        goto out;

    if(index_error > 0)
    {
        /* Nothing refers to a store without an index, so start over. */
        index.data = malloc(INDEX_HEADER_SIZE + INDEX_ENTRY_SIZE);
        store.data = malloc(RIF_SIZE * 2);
        if(!index.data || !store.data)
            goto out;
        header_init(&index, INDEX_HEADER_SIZE, "ridx", SERVICE_FIELD_INDEX, pkg.content_id);
        index.data[8] = 1;
        header_init(&store, RIF_SIZE, "rifa", SERVICE_FIELD_STORE, pkg.content_id);
    }
    else if(!index_usable
         || read_file(store_path, store_max, RIF_SIZE, &store)
         || !store_valid(&store, pkg.content_id))
    {
        klog_printf("kstuff-ng: license: %s has no license, but the %.*s license files are unreadable; left alone\n",
                    pkg.content_id, SERVICE_SIZE, pkg.content_id);
        goto out;
    }

    if(!index_append(&index, label, store.size))
    {
        klog_printf("kstuff-ng: license: %s has a full license index; left alone\n",
                    pkg.content_id);
        goto out;
    }
    memcpy(store.data + store.size, rif, RIF_SIZE);
    store.size += RIF_SIZE;
    /* The index goes last, so it never names a license that is not there. */
    if(write_file(store_path, &store) || write_file(index_path, &index))
    {
        klog_printf("kstuff-ng: license: cannot add %s (errno %d)\n", pkg.content_id, errno);
        goto out;
    }
    klog_printf("kstuff-ng: license: added %s\n", pkg.content_id);
    result = 1;

out:
    free(index.data);
    free(store.data);
    close(pkg.fd);
    return result;
}

/* Repairs every package named file that is depth directories below dir. */
static unsigned repair_tree(const char* dir, const char* file, unsigned depth)
{
    char path[PATH_SIZE];
    unsigned added = 0;
    if(!depth)
    {
        const int n = snprintf(path, sizeof(path), "%s/%s", dir, file);
        if(n < 0 || n >= (int)sizeof(path))
            return 0;
        return (unsigned)repair_package(path);
    }
    DIR* handle = opendir(dir);
    if(!handle)
        return 0;
    for(struct dirent* entry; (entry = readdir(handle));)
    {
        if(entry->d_name[0] == '.')
            continue;
        const int n = snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
        if(n >= 0 && n < (int)sizeof(path))
            added += repair_tree(path, file, depth - 1);
    }
    closedir(handle);
    return added;
}

unsigned fpkg_license_repair(void)
{
    unsigned added = 0;
    added += repair_tree("/user/app", "app.pkg", 1);
    added += repair_tree("/user/addcont", "ac.pkg", 2);
    added += repair_tree("/mnt/ext0/user/app", "app.pkg", 1);
    added += repair_tree("/mnt/ext0/user/addcont", "ac.pkg", 2);
    added += repair_tree("/mnt/ext1/user/app", "app.pkg", 1);
    added += repair_tree("/mnt/ext1/user/addcont", "ac.pkg", 2);
    return added;
}
