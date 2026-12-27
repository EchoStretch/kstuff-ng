#pragma once
#include <stdint.h>

int register_fake_key(const uint8_t key_data[32], uint16_t gen);
int unregister_fake_key(int key_id, uint16_t gen);
int claim_fake_key(int key_id, uint16_t gen);
void release_claimed_fake_key(int key_id);
void restore_claimed_fake_key(int key_id);
int get_fake_key(int key_id, uint16_t gen, uint8_t key_data[32]);
