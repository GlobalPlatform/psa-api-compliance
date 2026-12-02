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
    psa_algorithm_t         kdf_alg;
    psa_key_type_t          derived_type;
    psa_key_usage_t         derived_usage;
    psa_algorithm_t         derived_alg;
    size_t                  derived_bits;
    uint32_t                custom_flags;
    const uint8_t          *custom_data;
    size_t                  custom_data_length;
    psa_status_t            expected_status;
} test_data;

#define CUSTOM_FLAGS_DEFAULT  0U
#define CUSTOM_FLAGS_INVALID  1U

static const uint8_t derivation_secret[] = {
    0x49, 0x8e, 0xc7, 0x7d, 0x01, 0x95, 0x0d, 0x94,
    0x2c, 0x16, 0xa5, 0x3e, 0x99, 0x5f, 0xc9, 0x77
};
static const uint8_t derivation_salt[] = {0x73, 0x61, 0x6c, 0x74};
static const uint8_t derivation_info[] = {0x69, 0x6e, 0x66, 0x6f};
static const uint8_t derivation_seed[] = {0x73, 0x65, 0x65, 0x64};
static const uint8_t derivation_label[] = {0x6c, 0x61, 0x62, 0x65, 0x6c};

#ifdef ARCH_TEST_RSA
/* RSA public exponents are encoded as little-endian unsigned integers */
static const uint8_t rsa_exponent_65537[] = {0x01, 0x00, 0x01};
static const uint8_t rsa_exponent_2[] = {0x02};
#endif
#if defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
static const uint8_t aes_custom_data[] = {0x01};
#endif

static const test_data check1[] = {
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with AES 128\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_AES,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_ECC) && defined(ARCH_TEST_ECC_CURVE_SECP256R1)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with ECC key pair\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 256,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_TLS12_PRF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with TLS12-PRF\n",
    .kdf_alg            = PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_AES,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_2048)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom RSA 2048 exponent 65537\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_65537,
    .custom_data_length = sizeof(rsa_exponent_65537),
    .expected_status    = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_1024)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom RSA 1024 default exponent\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 1024,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_SUCCESS
},
#endif

#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom AES 128 with custom data\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_AES,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = aes_custom_data,
    .custom_data_length = sizeof(aes_custom_data),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_TLS12_PRF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_2048)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with RSA exponent 2\n",
    .kdf_alg            = PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 2048,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = rsa_exponent_2,
    .custom_data_length = sizeof(rsa_exponent_2),
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_AES) && defined(ARCH_TEST_AES_128)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with invalid usage flags\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_AES,
    .derived_usage      = SYS_ACS_KEY_USAGE_INVALID,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 128,
    .custom_flags       = CUSTOM_FLAGS_DEFAULT,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256) && \
    defined(ARCH_TEST_RSA) && defined(ARCH_TEST_RSA_1024)
{
    .test_desc          = "Test psa_key_derivation_output_key_custom with invalid custom flags\n",
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .derived_type       = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .derived_usage      = PSA_KEY_USAGE_EXPORT,
    .derived_alg        = PSA_ALG_NONE,
    .derived_bits       = 1024,
    .custom_flags       = CUSTOM_FLAGS_INVALID,
    .custom_data        = NULL,
    .custom_data_length = 0,
    .expected_status    = PSA_ERROR_INVALID_ARGUMENT
},
#endif
};
