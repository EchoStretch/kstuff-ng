#include <stdint.h>
#include <string.h>
#include "fakekeys.h"
#include "shared_area.h"

enum {
    FAKE_KEY_READY   = 1u << 16,
    FAKE_KEY_CLAIMED = 2u << 16,
    FAKE_KEY_GEN_MASK = 0xffffu,
};

int register_fake_key(const uint8_t key_data[32], uint16_t gen)
{
    if(!gen)
        return -1;
    uint64_t mask, mask1;
    mask = __atomic_load_n(&shared_area.bitmask, __ATOMIC_ACQUIRE);
    do
    {
        mask1 = (mask | (mask + 1)) & ((1ull << 63) - 1);
        if(mask1 == mask)
            return -1;
    }
    while(!__atomic_compare_exchange_n(&shared_area.bitmask, &mask, mask1, 1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    int key_idx = 63 - __builtin_clzll(mask ^ mask1);
    uint64_t bit = 1ull << key_idx;
    memcpy(shared_area.key_data[key_idx], key_data, 32);
    __atomic_fetch_or(&shared_area.ready_mask, bit, __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fake_key_gens.slot[key_idx], FAKE_KEY_READY | (uint32_t)gen, __ATOMIC_RELEASE);
    METRIC_INC(fake_key_registers);
    return key_idx;
}

int claim_fake_key(int key_id, uint16_t gen)
{
    if(key_id < 0 || key_id >= 63 || !gen)
    {
        METRIC_INC(fake_key_has_misses);
        return 0;
    }
    uint32_t expected = FAKE_KEY_READY | (uint32_t)gen;
    if(!__atomic_compare_exchange_n(&shared_area.fake_key_gens.slot[key_id],
                                    &expected, FAKE_KEY_CLAIMED | (uint32_t)gen,
                                    0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        METRIC_INC(fake_key_has_misses);
        return 0;
    }
    uint64_t bit = 1ull << key_id;
    __atomic_fetch_and(&shared_area.ready_mask, ~bit, __ATOMIC_RELEASE);
    METRIC_INC(fake_key_has_hits);
    return 1;
}

void release_claimed_fake_key(int key_id)
{
    if(key_id < 0 || key_id >= 63)
        return;
    uint64_t bit = 1ull << key_id;
    __atomic_store_n(&shared_area.fake_key_gens.slot[key_id], 0, __ATOMIC_RELEASE);
    __atomic_fetch_and(&shared_area.bitmask, ~bit, __ATOMIC_RELEASE);
    METRIC_INC(fake_key_unregisters);
}

void restore_claimed_fake_key(int key_id)
{
    if(key_id < 0 || key_id >= 63)
        return;
    uint32_t cur = __atomic_load_n(&shared_area.fake_key_gens.slot[key_id], __ATOMIC_ACQUIRE);
    uint32_t gen = cur & FAKE_KEY_GEN_MASK;
    if((cur & ~FAKE_KEY_GEN_MASK) != FAKE_KEY_CLAIMED || !gen)
        return;
    uint64_t bit = 1ull << key_id;
    __atomic_fetch_or(&shared_area.ready_mask, bit, __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fake_key_gens.slot[key_id], FAKE_KEY_READY | gen, __ATOMIC_RELEASE);
}

int unregister_fake_key(int key_id, uint16_t gen)
{
    if(!claim_fake_key(key_id, gen))
        return 0;
    release_claimed_fake_key(key_id);
    return 1;
}

int get_fake_key(int key_id, uint16_t gen, uint8_t key_data[32])
{
    if(key_id < 0 || key_id >= 63 || !gen)
    {
        METRIC_INC(fake_key_get_misses);
        return 0;
    }
    uint32_t want = FAKE_KEY_READY | (uint32_t)gen;
    if(__atomic_load_n(&shared_area.fake_key_gens.slot[key_id], __ATOMIC_ACQUIRE) != want)
    {
        METRIC_INC(fake_key_get_misses);
        return 0;
    }
    memcpy(key_data, shared_area.key_data[key_id], 32);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if(__atomic_load_n(&shared_area.fake_key_gens.slot[key_id], __ATOMIC_ACQUIRE) != want)
    {
        memset(key_data, 0, 32);
        METRIC_INC(fake_key_get_misses);
        return 0;
    }
    METRIC_INC(fake_key_get_hits);
    return 1;
}
