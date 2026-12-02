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
    psa_key_type_t          kek_type;
    size_t                  kek_bits;
    psa_key_usage_t         kek_usage;
    psa_algorithm_t         kek_policy_alg;
    psa_algorithm_t         wrap_alg;
    psa_key_type_t          dek_type;
    size_t                  dek_bits;
    psa_algorithm_t         dek_alg;
    psa_key_usage_t         dek_usage;
    size_t                  unwrap_bits;
    bool                    use_second_kek;
    psa_status_t            expected_wrap_status;
    psa_status_t            expected_unwrap_status;
} test_data;

#define WRAPPED_KEY_BUFFER_SIZE  32
#define CIPHER_BUFFER_SIZE       32

static const test_data check1[] = {
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128) && defined(ARCH_TEST_CTR_AES)
{
    .test_desc              = "Test psa_wrap_key and psa_unwrap_key with AES 128 KEK, "
                              "AES 128 DEK and KWP\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_SUCCESS
},
#ifdef ARCH_TEST_AES_256
{
    .test_desc              = "Test psa_wrap_key and psa_unwrap_key with AES 256 KEK, "
                              "AES 128 DEK and KWP\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 256,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_SUCCESS
},
#endif
{
    .test_desc              = "Test psa_wrap_key and psa_unwrap_key with AES 128 KEK, "
                              "AES 128 DEK and KW\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KW,
    .wrap_alg               = PSA_ALG_KW,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_SUCCESS
},

{
    .test_desc              = "Test psa_wrap_key with an invalid wrap algorithm\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP,
    .kek_policy_alg         = PSA_ALG_CTR,
    .wrap_alg               = PSA_ALG_CTR,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_ERROR_INVALID_ARGUMENT,
    .expected_unwrap_status = PSA_SUCCESS
},
{
    .test_desc              = "Test psa_unwrap_key with incompatible key attributes\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 256,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_ERROR_INVALID_ARGUMENT
},

{
    .test_desc              = "Test psa_unwrap_key with KEK usage set only to wrap\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_ERROR_NOT_PERMITTED
},
{
    .test_desc              = "Test psa_wrap_key with DEK missing export usage\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = false,
    .expected_wrap_status   = PSA_ERROR_NOT_PERMITTED,
    .expected_unwrap_status = PSA_SUCCESS
},

{
    .test_desc              = "Test psa_unwrap_key using a different KEK\n",
    .kek_type               = PSA_KEY_TYPE_AES,
    .kek_bits               = 128,
    .kek_usage              = PSA_KEY_USAGE_WRAP | PSA_KEY_USAGE_UNWRAP,
    .kek_policy_alg         = PSA_ALG_KWP,
    .wrap_alg               = PSA_ALG_KWP,
    .dek_type               = PSA_KEY_TYPE_AES,
    .dek_bits               = 128,
    .dek_alg                = PSA_ALG_CTR,
    .dek_usage              = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT |
                              PSA_KEY_USAGE_DECRYPT,
    .unwrap_bits            = 128,
    .use_second_kek         = true,
    .expected_wrap_status   = PSA_SUCCESS,
    .expected_unwrap_status = PSA_ERROR_INVALID_SIGNATURE
}
#endif
};
