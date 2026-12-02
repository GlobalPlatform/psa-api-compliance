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

#ifndef ML_DSA_VECTORS_H
#define ML_DSA_VECTORS_H

#include "val_crypto.h"

#define ML_DSA_SEED_SIZE          32
#define ML_DSA_MESSAGE_SIZE       952
#define ML_DSA_HASH_SIZE          32
#define ML_DSA_44_SIGNATURE_SIZE  2420
#define ML_DSA_87_SIGNATURE_SIZE  4627

extern const uint8_t ml_dsa_seed[ML_DSA_SEED_SIZE];
extern const uint8_t ml_dsa_message[ML_DSA_MESSAGE_SIZE];
extern const uint8_t ml_dsa_hash[ML_DSA_HASH_SIZE];
extern uint8_t ml_dsa_signature[BUFFER_SIZE_HIGH];

#endif /* ML_DSA_VECTORS_H */
