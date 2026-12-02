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

#ifndef ML_KEM_VECTORS_H
#define ML_KEM_VECTORS_H

#include <stdint.h>

#define ML_KEM_512_PUBLIC_KEY_SIZE  800
#define ML_KEM_512_KEY_PAIR_SIZE    64

#define ML_KEM_768_KEY_PAIR_SIZE    64

extern const uint8_t ml_kem_512_public_key[ML_KEM_512_PUBLIC_KEY_SIZE];
extern const uint8_t ml_kem_512_key_pair[ML_KEM_512_KEY_PAIR_SIZE];

extern const uint8_t ml_kem_768_key_pair[ML_KEM_768_KEY_PAIR_SIZE];

#endif /* ML_KEM_VECTORS_H */
