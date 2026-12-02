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
    char                 test_desc[75];
    psa_algorithm_t      alg;
    psa_algorithm_t      h2e_alg;
    psa_algorithm_t      kdf_alg;
    psa_pake_primitive_t pake_primitive;
    psa_key_type_t       token_type;
    size_t               token_bits;
    size_t               expected_pmk_size;
    size_t               derived_size;
    const uint8_t       *rejected_groups;
    size_t               rejected_groups_size;
    uint8_t              use_password_token;
} test_data;

#define WPA3_SAE_PMKID_SIZE         16u
#define WPA3_SAE_SHA256_BITS        256u
#define WPA3_SAE_PMK_SIZE_BYTES     32u

#define WPA3_SAE_SHA256_OUTPUT_SIZE 32u
#define WPA3_SAE_USE_PASSWORD       0u
#define WPA3_SAE_USE_PASSWORD_TOKEN 1u

static const uint8_t rejected_groups_p256[] = {20, 0, 21, 0};

static const test_data check1[] = {
#if defined(ARCH_TEST_WPA3_SAE) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_ECC_CURVE_SECP256R1)
{
    .test_desc            = "WPA3-SAE Test - WPA3-SAE Fixed algorithm (looping)\n",
    .alg                  = PSA_ALG_WPA3_SAE_FIXED(PSA_ALG_SHA_256),
    .h2e_alg              = PSA_ALG_WPA3_SAE_H2E(PSA_ALG_SHA_256),
    .kdf_alg              = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .pake_primitive       = PSA_PAKE_PRIMITIVE(PSA_PAKE_PRIMITIVE_TYPE_ECC, PSA_ECC_FAMILY_SECP_R1,
                                             WPA3_SAE_SHA256_BITS),
    .token_type           = PSA_KEY_TYPE_WPA3_SAE_ECC(PSA_ECC_FAMILY_SECP_R1),
    .token_bits           = WPA3_SAE_SHA256_BITS,
    .expected_pmk_size    = WPA3_SAE_PMK_SIZE_BYTES,
    .derived_size         = WPA3_SAE_SHA256_OUTPUT_SIZE,
    .rejected_groups      = rejected_groups_p256,
    .rejected_groups_size = sizeof(rejected_groups_p256),
    .use_password_token   = WPA3_SAE_USE_PASSWORD
},
{
    .test_desc            = "WPA3-SAE Test - WPA3-SAE GDH algorithm\n",
    .alg                  = PSA_ALG_WPA3_SAE_GDH(PSA_ALG_SHA_256),
    .h2e_alg              = PSA_ALG_WPA3_SAE_H2E(PSA_ALG_SHA_256),
    .kdf_alg              = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .pake_primitive       = PSA_PAKE_PRIMITIVE(PSA_PAKE_PRIMITIVE_TYPE_ECC, PSA_ECC_FAMILY_SECP_R1,
                                             WPA3_SAE_SHA256_BITS),
    .token_type           = PSA_KEY_TYPE_WPA3_SAE_ECC(PSA_ECC_FAMILY_SECP_R1),
    .token_bits           = WPA3_SAE_SHA256_BITS,
    .expected_pmk_size    = WPA3_SAE_PMK_SIZE_BYTES,
    .derived_size         = WPA3_SAE_SHA256_OUTPUT_SIZE,
    .rejected_groups      = rejected_groups_p256,
    .rejected_groups_size = sizeof(rejected_groups_p256),
    .use_password_token   = WPA3_SAE_USE_PASSWORD_TOKEN
}
#endif
};
