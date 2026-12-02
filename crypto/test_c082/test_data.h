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
    char                    test_desc[85];
    psa_key_type_t          type;
    psa_key_usage_t         usage_flags;
    psa_algorithm_t         alg;
    size_t                  bits;
    uint32_t                custom_flags;
    const uint8_t          *custom_data;
    size_t                  custom_data_length;
    psa_status_t            expected_status;
} test_data;

#define CUSTOM_FLAGS_DEFAULT  0U
#define CUSTOM_FLAGS_INVALID  1U

/* RSA public exponents are encoded as little-endian unsigned integers. */
#ifdef ARCH_TEST_RSA
static const uint8_t rsa_exponent_65537[] = {0x01, 0x00, 0x01};
#endif
#if defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_2048) && \
    !defined(ARCH_TEST_SKIP_RSA_2048_GEN_KEY)
static const uint8_t rsa_exponent_3[] = {0x03};
static const uint8_t rsa_exponent_2[] = {0x02};
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
static const uint8_t aes_custom_data[] = {0x01};
#endif

static const test_data check1[] = {
#if defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_2048) && \
    !defined(ARCH_TEST_SKIP_RSA_2048_GEN_KEY)
{
    .test_desc          = "Test psa_generate_key_custom with RSA 2048 and default custom data\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
{
    .test_desc          = "Test psa_generate_key_custom with RSA 2048 and exponent 65537\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_SUCCESS
},
{
    .test_desc          = "Test psa_generate_key_custom with RSA 2048 and exponent 3\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_3,
    .custom_data_length = sizeof(rsa_exponent_3),
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_1024)
{
    .test_desc          = "Test psa_generate_key_custom with RSA 1024 and exponent 65537\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 1024,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_generate_key_custom with AES 128 and default custom data\n",
    .type               = PSA_KEY_TYPE_AES,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
#endif

#if defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_1024)
{
    .test_desc          = "Test psa_generate_key_custom with invalid usage flags\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = SYS_ACS_KEY_USAGE_INVALID,
    .alg                = PSA_ALG_NONE,
    .bits               = 1024,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc          = "Test psa_generate_key_custom with invalid custom flags\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 1024,
    .custom_flags       = CUSTOM_FLAGS_INVALID,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_2048) && \
    !defined(ARCH_TEST_SKIP_RSA_2048_GEN_KEY)
{
    .test_desc          = "Test psa_generate_key_custom with RSA 2048 and exponent 2\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_2,
    .custom_data_length = sizeof(rsa_exponent_2),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#ifdef ARCH_TEST_RSA
{
    .test_desc          = "Test psa_generate_key_custom with invalid RSA key size\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 1234,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_generate_key_custom with custom data for AES 128\n",
    .type               = PSA_KEY_TYPE_AES,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = aes_custom_data,
    .custom_data_length = sizeof(aes_custom_data),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif

#ifdef ARCH_TEST_RSA
{
    .test_desc          = "Test psa_generate_key_custom with unsupported RSA key size 8192\n",
    .type               = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .usage_flags        = PSA_KEY_USAGE_EXPORT,
    .alg                = PSA_ALG_NONE,
    .bits               = 8192,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_ERROR_NOT_SUPPORTED
},
#endif
};
