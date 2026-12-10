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
    char                    test_desc[100];
    psa_key_type_t          key_type;
    const uint8_t          *key_data;
    size_t                  key_data_length;
    psa_key_usage_t         policy_usage;
    psa_algorithm_t         policy_alg;
    psa_algorithm_t         check_alg;
    psa_key_usage_t         check_usage;
    psa_status_t            expected_status;
} test_data;

static const test_data check1[] = {
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128) && defined(ARCH_TEST_CTR_AES)
{
    .test_desc       = "Test psa_check_key_usage with AES 128 CTR encrypt\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .policy_alg      = PSA_ALG_CTR,
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_ENCRYPT,
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_check_key_usage with AES 128 CTR decrypt\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .policy_alg      = PSA_ALG_CTR,
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_DECRYPT,
    .expected_status = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_HMAC) && defined(ARCH_TEST_SHA256)
{
    .test_desc       = "Test psa_check_key_usage with HMAC SHA256 sign message\n",
    .key_type        = PSA_KEY_TYPE_HMAC,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_SIGN_MESSAGE,
    .policy_alg      = PSA_ALG_HMAC(PSA_ALG_SHA_256),
    .check_alg       = PSA_ALG_HMAC(PSA_ALG_SHA_256),
    .check_usage     = PSA_KEY_USAGE_SIGN_MESSAGE,
    .expected_status = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_ECC) && defined(ARCH_TEST_ECC_CURVE_SECP256R1) && \
    defined(ARCH_TEST_ECDSA) && defined(ARCH_TEST_SHA256)
{
    .test_desc       = "Test psa_check_key_usage with ECDSA SHA256 sign hash\n",
    .key_type        = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
    .key_data        = ecdh_secp_256_r1_prv_key,
    .key_data_length = ECDH_SECP_256_R1_PRV_KEY_LEN,
    .policy_usage    = PSA_KEY_USAGE_SIGN_HASH,
    .policy_alg      = PSA_ALG_ECDSA(PSA_ALG_SHA_256),
    .check_alg       = PSA_ALG_ECDSA(PSA_ALG_SHA_256),
    .check_usage     = PSA_KEY_USAGE_SIGN_HASH,
    .expected_status = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc       = "Test psa_check_key_usage with key management usage\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_EXPORT,
    .policy_alg      = PSA_ALG_NONE,
    .check_alg       = PSA_ALG_NONE,
    .check_usage     = PSA_KEY_USAGE_EXPORT,
    .expected_status = PSA_SUCCESS
},
#endif

#if defined(ARCH_TEST_ECC) && defined(ARCH_TEST_ECC_CURVE_SECP256R1) && \
    defined(ARCH_TEST_ECDSA) && defined(ARCH_TEST_SHA256)
{
    .test_desc       = "Test psa_check_key_usage with wildcard ECDSA algorithm\n",
    .key_type        = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
    .key_data        = ecdh_secp_256_r1_prv_key,
    .key_data_length = ECDH_SECP_256_R1_PRV_KEY_LEN,
    .policy_usage    = PSA_KEY_USAGE_SIGN_HASH,
    .policy_alg      = PSA_ALG_ECDSA(PSA_ALG_SHA_256),
    .check_alg       = PSA_ALG_ECDSA(PSA_ALG_ANY_HASH),
    .check_usage     = PSA_KEY_USAGE_SIGN_HASH,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128) && defined(ARCH_TEST_CTR_AES)
{
    .test_desc       = "Test psa_check_key_usage with key management usage and CTR\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_EXPORT,
    .policy_alg      = PSA_ALG_CTR,
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_EXPORT,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc       = "Test psa_check_key_usage with CTR and sign hash usage\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_SIGN_HASH,
    .policy_alg      = PSA_ALG_CTR,
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_SIGN_HASH,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_HMAC) && defined(ARCH_TEST_SHA256) && defined(ARCH_TEST_CTR_AES)
{
    .test_desc       = "Test psa_check_key_usage with HMAC key and CTR encrypt\n",
    .key_type        = PSA_KEY_TYPE_HMAC,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_ENCRYPT,
    .policy_alg      = PSA_ALG_HMAC(PSA_ALG_SHA_256),
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_ENCRYPT,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128) && defined(ARCH_TEST_CTR_AES)
{
    .test_desc       = "Test psa_check_key_usage with multiple usage flags\n",
    .key_type        = PSA_KEY_TYPE_AES,
    .key_data        = input_bytes_data,
    .key_data_length = INPUT_BYTES_DATA_LEN,
    .policy_usage    = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .policy_alg      = PSA_ALG_CTR,
    .check_alg       = PSA_ALG_CTR,
    .check_usage     = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
};
