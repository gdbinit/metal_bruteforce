/*
 __  __      _        _                            
|  \/  | ___| |_ __ _| |                           
| |\/| |/ _ \ __/ _` | |                           
| |  | |  __/ || (_| | |                           
|_|__|_|\___|\__\__,_|_|     __                    
  | __ ) _ __ _   _| |_ ___ / _| ___  _ __ ___ ___ 
  |  _ \| '__| | | | __/ _ \ |_ / _ \| '__/ __/ _ \
  | |_) | |  | |_| | ||  __/  _| (_) | | | (_|  __/
  |____/|_|   \__,_|\__\___|_|  \___/|_|  \___\___|

A small Metal based 40-bit RC4 bruteforcer

This is the Metal based kernel to crack RC4

(c) fG!, 2025, All rights reserved.
reverser@put.as - https://reverse.put.as

This program is free software: you can redistribute it and/or modify 
it under the terms of the GNU General Public License as published by 
the Free Software Foundation, either version 3 of the License, or 
(at your option) any later version.

This program is distributed in the hope that it will be useful, but 
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License 
for more details.

You should have received a copy of the GNU General Public License along 
with this program. If not, see <https://www.gnu.org/licenses/>.

*/

#include <metal_stdlib>
using namespace metal;

#define FULL_KEY_SIZE 16   // 128-bit key
#define BRUTE_KEY_SIZE 5   // 40-bit portion to brute-force
#define DATA_LEN 8         // length of ciphertext and known plaintext

typedef struct input {
    uint8_t ciphertext[DATA_LEN];
    uint8_t known_plaintext[DATA_LEN];
    uint64_t offset;
} input_t;

typedef struct output {
    atomic_uint found;
    uint8_t key[FULL_KEY_SIZE];
} output_t;

// thread_position_in_grid gives us the pixel coordinate in the grid
// since it's just a giant 1 x (1 << 20) grid it gives us a 0 to 1 << 20 - 1 array
// so it's the counter we need to bruteforce
kernel void rc4_bruteforce(
    constant input_t &input         [[ buffer(0) ]],
    device output_t *output         [[ buffer(1) ]],
    uint grid_index                 [[ thread_position_in_grid ]]
) {
    // Exit early if another thread already found the key
    if (atomic_load_explicit(&output->found, memory_order_relaxed) != 0) {
        return;
    }
    // Build the full 128-bit key, where only the first 5 bytes vary
    uint8_t key[FULL_KEY_SIZE] = {0}; // zero-fill by default
    // Fill only the first 5 bytes (40 bits) from the grid_index
    // we need to add the current base otherwise we never get out of the same interval
    uint64_t k = (uint64_t)grid_index + input.offset;
    // manually unrolling this loop produces no benefits in this version
    for (short i = 0; i < BRUTE_KEY_SIZE; i++) {
        key[BRUTE_KEY_SIZE - 1 - i] = (k >> (i * 8)) & 0xFF;
    }

    // RC4 Key Scheduling Algorithm (KSA)
    uint8_t S[256];
    for (uint i = 0; i < 256; i++) {
        S[i] = i;
    }

    uint8_t j = 0;
    for (short i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % FULL_KEY_SIZE]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
    }

    // === RC4 PRGA (decrypt 8 bytes) ===
    uint8_t decrypted[DATA_LEN];
    for (short i = 0; i < DATA_LEN; i++) {
        decrypted[i] = input.ciphertext[i];
    }

    int i = 0;
    j = 0;
    bool match = true;
    for (short k = 0; k < DATA_LEN; k++) {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;

        uint8_t rnd = S[(S[i] + S[j]) & 0xFF];
        decrypted[k] ^= rnd;
        // test the decrypted output
        // if inside a loop might kill performance because killing unroll possibilities
        // plus all the gpu parallel execution
        // since performance is already dead because of this stack size
        // this doesn't seem to have any negative impact, even a small positive one since we exit early on bad keys
        if (decrypted[k] != input.known_plaintext[k]) {
            match = false;
            break;
        }
    }

    // store the key to transfer to CPU if decryption was correct
    if (match) {
        if (atomic_exchange_explicit(&output->found, 1, memory_order_relaxed) == 0) {
            for (short i = 0; i < BRUTE_KEY_SIZE; i++) {
                output->key[i] = key[i];
            }
        }
    }    
}
