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

#include "test_crypto_common.h"

typedef struct {
    char                    test_desc[75];
    psa_key_lifetime_t      lifetime;
    psa_key_usage_t         usage_flags;
    const uint8_t          *label;
    size_t                  label_length;
    psa_status_t            expected_status[2];
} test_data;

#define KEY_USAGE_NONE  0U

static const uint8_t unknown_key_label[] = {
    0x50, 0x53, 0x41, 0x5f, 0x41, 0x43, 0x53, 0x5f, 0x55, 0x4e, 0x4b, 0x4e, 0x4f, 0x57, 0x4e };

static const test_data check1[] = {
{
    .test_desc       = "Test psa_attach_key with an unknown key label\n",
    .lifetime        = PSA_KEY_LIFETIME_VOLATILE,
    .usage_flags     = KEY_USAGE_NONE,
    .label           = unknown_key_label,
    .label_length    = sizeof(unknown_key_label),
    .expected_status = {PSA_ERROR_DOES_NOT_EXIST, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc       = "Test psa_attach_key with a persistent key lifetime\n",
    .lifetime        = PSA_KEY_LIFETIME_PERSISTENT,
    .usage_flags     = KEY_USAGE_NONE,
    .label           = unknown_key_label,
    .label_length    = sizeof(unknown_key_label),
    .expected_status = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc       = "Test psa_attach_key with invalid key usage flags\n",
    .lifetime        = PSA_KEY_LIFETIME_VOLATILE,
    .usage_flags     = SYS_ACS_KEY_USAGE_INVALID,
    .label           = unknown_key_label,
    .label_length    = sizeof(unknown_key_label),
    .expected_status = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
};
