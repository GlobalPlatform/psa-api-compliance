/** @file
 * Copyright 2026 GlobalPlatform, Inc. and contributors
 * SPDX-License-Identifier : Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/

#ifndef SLH_DSA_VECTORS_H
#define SLH_DSA_VECTORS_H

#include <stdint.h>

/* SLH-DSA test vectors from NIST ACVP FIPS 205 validation data */
#define SLH_DSA_SHA2_128F_KEY_PAIR_SIZE    64
#define SLH_DSA_SHA2_128F_PUBLIC_KEY_SIZE  32
#define SLH_DSA_SHA2_128F_MESSAGE_SIZE     5024
#define SLH_DSA_SHA2_128F_SIGNATURE_SIZE   17088
#define SLH_DSA_SHA2_128F_HASH_SIZE        32

#define SLH_DSA_SHA2_256F_KEY_PAIR_SIZE    128
#define SLH_DSA_SHA2_256F_PUBLIC_KEY_SIZE  64
#define SLH_DSA_SHA2_256F_MESSAGE_SIZE     2750
#define SLH_DSA_SHA2_256F_SIGNATURE_SIZE   49856
#define SLH_DSA_SHA2_256F_HASH_SIZE        64

extern uint8_t slh_dsa_signature[SLH_DSA_SHA2_256F_SIGNATURE_SIZE];

extern const uint8_t slh_dsa_sha2_128f_key_pair[SLH_DSA_SHA2_128F_KEY_PAIR_SIZE];
extern const uint8_t slh_dsa_sha2_128f_public_key[SLH_DSA_SHA2_128F_PUBLIC_KEY_SIZE];
extern const uint8_t slh_dsa_sha2_128f_message[SLH_DSA_SHA2_128F_MESSAGE_SIZE];
extern const uint8_t slh_dsa_sha2_128f_expected_signature[SLH_DSA_SHA2_128F_SIGNATURE_SIZE];
extern const uint8_t slh_dsa_sha2_128f_hash[SLH_DSA_SHA2_128F_HASH_SIZE];

extern const uint8_t slh_dsa_sha2_256f_key_pair[SLH_DSA_SHA2_256F_KEY_PAIR_SIZE];
extern const uint8_t slh_dsa_sha2_256f_public_key[SLH_DSA_SHA2_256F_PUBLIC_KEY_SIZE];
extern const uint8_t slh_dsa_sha2_256f_message[SLH_DSA_SHA2_256F_MESSAGE_SIZE];
extern const uint8_t slh_dsa_sha2_256f_expected_signature[SLH_DSA_SHA2_256F_SIGNATURE_SIZE];
extern const uint8_t slh_dsa_sha2_256f_hash[SLH_DSA_SHA2_256F_HASH_SIZE];

#define slh_dsa_sha2_128f_signature  slh_dsa_signature
#define slh_dsa_sha2_256f_signature  slh_dsa_signature

#endif /* SLH_DSA_VECTORS_H */
