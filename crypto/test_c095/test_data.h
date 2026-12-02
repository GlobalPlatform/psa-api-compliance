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
    psa_key_type_t          type;
    const uint8_t          *data;
    size_t                  data_length;
    psa_key_usage_t         usage_flag;
    psa_algorithm_t         alg;
    const uint8_t          *hash;
    size_t                  hash_length;
    const uint8_t          *context;
    size_t                  context_length;
    const uint8_t          *signature;
    size_t                  signature_length;
    psa_status_t            expected_status;
} test_data;

static const test_data check1[] = {
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN_RAW)
{
    .test_desc        = "Test psa_verify_hash_with_context with RSA PKCS1v1.5 raw\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .hash             = sha_256_hash,
    .hash_length      = 32,
    .context          = NULL,
    .context_length   = 0,
    .signature        = signature_1,
    .signature_length = 128,
    .expected_status  = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN) && \
    defined(ARCH_TEST_SHA256)
{
    .test_desc        = "Test psa_verify_hash_with_context with RSA PKCS1v1.5 SHA-256\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .hash             = sha_256_hash,
    .hash_length      = 32,
    .context          = NULL,
    .context_length   = 0,
    .signature        = signature_2,
    .signature_length = 128,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc        = "Test psa_verify_hash_with_context with Ed448ph context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = eddsa_448ph_keypair,
    .data_length      = 57,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_ED448PH,
    .hash             = shake_256_hash_eddsa448,
    .hash_length      = 64,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = eddsa_448ph_signature,
    .signature_length = 114,
    .expected_status  = PSA_SUCCESS
},
#endif

#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN_RAW)
{
    .test_desc        = "Test psa_verify_hash_with_context with incorrect usage flag\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_ENCRYPT,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .hash             = sha_256_hash,
    .hash_length      = 32,
    .signature        = signature_1,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_NOT_PERMITTED
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc        = "Test psa_verify_hash_with_context with invalid Ed448ph signature\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = eddsa_448_keypair,
    .data_length      = 57,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_ED448PH,
    .hash             = shake_256_hash_eddsa448ctx,
    .hash_length      = 64,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = ed448ctx_signature,
    .signature_length = 114,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},
#endif
#if defined(ARCH_TEST_SHA256) && defined(ARCH_TEST_DETERMINISTIC_ECDSA) && \
    defined(ARCH_TEST_ECC_CURVE_SECP256R1)
{
    .test_desc        = "Test psa_verify_hash_with_context with ECDSA non-zero context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
    .data             = ec_keypair_deterministic,
    .data_length      = 32,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
    .hash             = sha_256_hash,
    .hash_length      = 32,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = signature_3,
    .signature_length = 64,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc        = "Test psa_verify_hash_with_context with Ed448ph SHA-256 prehash\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = eddsa_448ph_keypair,
    .data_length      = 57,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_ED448PH,
    .hash             = sha_256_hash,
    .hash_length      = 32,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = eddsa_448ph_signature,
    .signature_length = 114,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc        = "Test psa_verify_hash_with_context with pure Ed25519 context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = eddsa_25519_keypair,
    .data_length      = 32,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_HASH,
    .alg              = PSA_ALG_PURE_EDDSA,
    .hash             = sha_512_hash_eddsa519,
    .hash_length      = 64,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = eddsa_25519_signature,
    .signature_length = 64,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
}
#endif
};
