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
    psa_algorithm_t         alg;
    psa_status_t            expected_status[2];
} test_data;

static const test_data check1[] = {
{
    .test_desc       = "Test psa_xof_setup with SHAKE128\n",
    .alg             = PSA_ALG_SHAKE128,
    .expected_status = {PSA_SUCCESS, PSA_SUCCESS}
},
{
    .test_desc       = "Test psa_xof_setup with SHAKE256\n",
    .alg             = PSA_ALG_SHAKE256,
    .expected_status = {PSA_SUCCESS, PSA_SUCCESS}
},
{
    .test_desc       = "Test psa_xof_setup with ASCON-XOF128\n",
    .alg             = PSA_ALG_ASCON_XOF128,
    .expected_status = {PSA_SUCCESS, PSA_SUCCESS}
},
{
    .test_desc       = "Test psa_xof_setup with ASCON-CXOF128\n",
    .alg             = PSA_ALG_ASCON_CXOF128,
    .expected_status = {PSA_SUCCESS, PSA_SUCCESS}
},

{
    .test_desc       = "Test psa_xof_setup with SHA256\n",
    .alg             = PSA_ALG_SHA_256,
    .expected_status = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc       = "Test psa_xof_setup with HMAC SHA256\n",
    .alg             = PSA_ALG_HMAC(PSA_ALG_SHA_256),
    .expected_status = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
}
};
