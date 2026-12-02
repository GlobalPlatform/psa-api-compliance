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
    const uint8_t          *context;
    size_t                  context_length;
    psa_status_t            expected_status;
} test_data;

static const uint8_t context_tls[] = "TLS";
static const uint8_t context_ctx[] = "CTX";

static const test_data check1[] = {
{
    .test_desc       = "Test psa_xof_set_context with ASCON-CXOF128 and TLS context\n",
    .alg             = PSA_ALG_ASCON_CXOF128,
    .context         = context_tls,
    .context_length  = sizeof(context_tls) - 1,
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_xof_set_context with ASCON-CXOF128 and null context\n",
    .alg             = PSA_ALG_ASCON_CXOF128,
    .context         = NULL,
    .context_length  = 0,
    .expected_status = PSA_SUCCESS
},

{
    .test_desc       = "Test psa_xof_set_context with SHAKE256 and null context\n",
    .alg             = PSA_ALG_SHAKE256,
    .context         = NULL,
    .context_length  = 0,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc       = "Test psa_xof_set_context with SHAKE128 and CTX context\n",
    .alg             = PSA_ALG_SHAKE128,
    .context         = context_ctx,
    .context_length  = sizeof(context_ctx) - 1,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc       = "Test psa_xof_set_context with a non-XOF setup algorithm\n",
    .alg             = PSA_ALG_SHA_256,
    .context         = NULL,
    .context_length  = 0,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},

{
    .test_desc       = "Test psa_xof_set_context before psa_xof_setup\n",
    .alg             = PSA_ALG_ASCON_CXOF128,
    .context         = context_tls,
    .context_length  = sizeof(context_tls) - 1,
    .expected_status = PSA_ERROR_BAD_STATE
}
};
