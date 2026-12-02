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

#ifndef LMS_HSS_VECTORS_H
#define LMS_HSS_VECTORS_H

#include <stdint.h>

/* LMS and HSS test vectors from RFC 8554 Appendix F */
#define LMS_TC1_PUBLIC_KEY_SIZE  56
#define LMS_TC1_MESSAGE_SIZE     162
#define LMS_TC1_SIGNATURE_SIZE   1292

#define HSS_TC2_PUBLIC_KEY_SIZE  60
#define HSS_TC2_MESSAGE_SIZE     131
#define HSS_TC2_SIGNATURE_SIZE   3860

extern const uint8_t lms_tc1_public_key[LMS_TC1_PUBLIC_KEY_SIZE];
extern const uint8_t lms_tc1_message[LMS_TC1_MESSAGE_SIZE];
extern const uint8_t lms_tc1_signature[LMS_TC1_SIGNATURE_SIZE];

extern const uint8_t hss_tc2_public_key[HSS_TC2_PUBLIC_KEY_SIZE];
extern const uint8_t hss_tc2_message[HSS_TC2_MESSAGE_SIZE];
extern const uint8_t hss_tc2_signature[HSS_TC2_SIGNATURE_SIZE];

#endif /* LMS_HSS_VECTORS_H */
