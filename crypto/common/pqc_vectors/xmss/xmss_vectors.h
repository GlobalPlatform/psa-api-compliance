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
 */

#ifndef XMSS_VECTORS_H
#define XMSS_VECTORS_H

#include <stdint.h>

/* XMSS reference implementation vectors for the RFC 8391 parameter sets */
#define XMSS_SHA2_10_256_PUBLIC_KEY_SIZE       68
#define XMSS_SHA2_10_256_MESSAGE_SIZE          1
#define XMSS_SHA2_10_256_SIGNATURE_SIZE        2500

#define XMSSMT_SHA2_20_2_256_PUBLIC_KEY_SIZE   68
#define XMSSMT_SHA2_20_2_256_MESSAGE_SIZE      1
#define XMSSMT_SHA2_20_2_256_SIGNATURE_SIZE    4963

extern const uint8_t xmss_sha2_10_256_public_key[XMSS_SHA2_10_256_PUBLIC_KEY_SIZE];
extern const uint8_t xmss_sha2_10_256_message[XMSS_SHA2_10_256_MESSAGE_SIZE];
extern const uint8_t xmss_sha2_10_256_signature[XMSS_SHA2_10_256_SIGNATURE_SIZE];

extern const uint8_t xmssmt_sha2_20_2_256_public_key[XMSSMT_SHA2_20_2_256_PUBLIC_KEY_SIZE];
extern const uint8_t xmssmt_sha2_20_2_256_message[XMSSMT_SHA2_20_2_256_MESSAGE_SIZE];
extern const uint8_t xmssmt_sha2_20_2_256_signature[XMSSMT_SHA2_20_2_256_SIGNATURE_SIZE];

#endif /* XMSS_VECTORS_H */
