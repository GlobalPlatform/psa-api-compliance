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
#include "pqc_vectors/ml_dsa/ml_dsa_vectors.h"
#include "pqc_vectors/slh_dsa/slh_dsa_vectors.h"

typedef struct {
    char                    test_desc[75];
    psa_key_type_t          type;
    size_t                  bits;
    const uint8_t          *data;
    size_t                  data_length;
    psa_key_usage_t         usage_flag;
    psa_algorithm_t         alg;
    const uint8_t          *hash;
    size_t                  hash_length;
    const uint8_t          *context;
    size_t                  context_length;
    size_t                  signature_size;
    const uint8_t          *expected_signature;
    size_t                  expected_signature_length;
    psa_status_t            expected_status;
} test_data;

static const test_data check1[] = {
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN_RAW)
{
    .test_desc                 = "Test psa_sign_hash_with_context with RSA PKCS1v1.5 raw\n",
    .type                      = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data                      = rsa_128_key_pair,
    .data_length               = 610,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .hash                      = sha_256_hash,
    .hash_length               = 32,
    .context                   = NULL,
    .context_length            = 0,
    .signature_size            = 128,
    .expected_signature        = signature_1,
    .expected_signature_length = 128,
    .expected_status           = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc                 = "Test psa_sign_hash_with_context with Ed448ph context\n",
    .type                      = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data                      = eddsa_448ph_keypair,
    .data_length               = 57,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_ED448PH,
    .hash                      = shake_256_hash_eddsa448,
    .hash_length               = 64,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = 114,
    .expected_signature        = eddsa_448ph_signature,
    .expected_signature_length = 114,
    .expected_status           = PSA_SUCCESS
},
#endif

#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN_RAW)
{
    .test_desc       = "Test psa_sign_hash_with_context with incorrect usage flag\n",
    .type            = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data            = rsa_128_key_pair,
    .data_length     = 610,
    .usage_flag      = PSA_KEY_USAGE_ENCRYPT,
    .alg             = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .hash            = sha_256_hash,
    .hash_length     = 32,
    .signature_size  = 128,
    .expected_status = PSA_ERROR_NOT_PERMITTED
},
{
    .test_desc       = "Test psa_sign_hash_with_context with small output buffer\n",
    .type            = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data            = rsa_128_key_pair,
    .data_length     = 610,
    .usage_flag      = PSA_KEY_USAGE_SIGN_HASH,
    .alg             = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .hash            = sha_256_hash,
    .hash_length     = 32,
    .signature_size  = 127,
    .expected_status = PSA_ERROR_BUFFER_TOO_SMALL
},
#endif
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN) && \
    defined(ARCH_TEST_SHA256)
{
    .test_desc       = "Test psa_sign_hash_with_context with RSA non-zero context\n",
    .type            = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data            = rsa_128_key_pair,
    .data_length     = 610,
    .usage_flag      = PSA_KEY_USAGE_SIGN_HASH,
    .alg             = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .hash            = sha_256_hash,
    .hash_length     = 32,
    .context         = context_foo,
    .context_length  = 3,
    .signature_size  = 128,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc       = "Test psa_sign_hash_with_context with Ed448ph SHA-256 prehash\n",
    .type            = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data            = eddsa_448ph_keypair,
    .data_length     = 57,
    .usage_flag      = PSA_KEY_USAGE_SIGN_HASH,
    .alg             = PSA_ALG_ED448PH,
    .hash            = sha_256_hash,
    .hash_length     = 32,
    .context         = context_foo,
    .context_length  = 3,
    .signature_size  = 114,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
{
    .test_desc       = "Test psa_sign_hash_with_context with pure Ed25519 context\n",
    .type            = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data            = eddsa_25519_keypair,
    .data_length     = 32,
    .usage_flag      = PSA_KEY_USAGE_SIGN_HASH,
    .alg             = PSA_ALG_PURE_EDDSA,
    .hash            = sha_512_hash_eddsa519,
    .hash_length     = 64,
    .context         = context_foo,
    .context_length  = 3,
    .signature_size  = 64,
    .expected_status = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#if defined(ARCH_TEST_ML_DSA) && defined(ARCH_TEST_SHA256)
{
    .test_desc                 = "Test psa_sign_hash_with_context with Hash ML-DSA-44\n",
    .type                      = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits                      = 128,
    .data                      = ml_dsa_seed,
    .data_length               = ML_DSA_SEED_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256),
    .hash                      = ml_dsa_hash,
    .hash_length               = ML_DSA_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = ML_DSA_44_SIGNATURE_SIZE,
    .expected_signature_length = ML_DSA_44_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_sign_hash_with_context with deterministic "
                                 "Hash ML-DSA-44\n",
    .type                      = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits                      = 128,
    .data                      = ml_dsa_seed,
    .data_length               = ML_DSA_SEED_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_DETERMINISTIC_HASH_ML_DSA(PSA_ALG_SHA_256),
    .hash                      = ml_dsa_hash,
    .hash_length               = ML_DSA_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = ML_DSA_44_SIGNATURE_SIZE,
    .expected_signature_length = ML_DSA_44_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_sign_hash_with_context with Hash ML-DSA-87\n",
    .type                      = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits                      = 256,
    .data                      = ml_dsa_seed,
    .data_length               = ML_DSA_SEED_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256),
    .hash                      = ml_dsa_hash,
    .hash_length               = ML_DSA_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = ML_DSA_87_SIGNATURE_SIZE,
    .expected_signature_length = ML_DSA_87_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_sign_hash_with_context with deterministic "
                                 "Hash ML-DSA-87\n",
    .type                      = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits                      = 256,
    .data                      = ml_dsa_seed,
    .data_length               = ML_DSA_SEED_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_DETERMINISTIC_HASH_ML_DSA(PSA_ALG_SHA_256),
    .hash                      = ml_dsa_hash,
    .hash_length               = ML_DSA_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = ML_DSA_87_SIGNATURE_SIZE,
    .expected_signature_length = ML_DSA_87_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_SLH_DSA
#ifdef ARCH_TEST_SHA256
{
    .test_desc                 = "Test psa_sign_hash_with_context with Hash SLH-DSA SHA2-128f\n",
    .type                      = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits                      = 128,
    .data                      = slh_dsa_sha2_128f_key_pair,
    .data_length               = SLH_DSA_SHA2_128F_KEY_PAIR_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_HASH_SLH_DSA(PSA_ALG_SHA_256),
    .hash                      = slh_dsa_sha2_128f_hash,
    .hash_length               = SLH_DSA_SHA2_128F_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_signature_length = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_sign_hash_with_context with deterministic "
                                 "Hash SLH-DSA SHA2-128f\n",
    .type                      = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits                      = 128,
    .data                      = slh_dsa_sha2_128f_key_pair,
    .data_length               = SLH_DSA_SHA2_128F_KEY_PAIR_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_DETERMINISTIC_HASH_SLH_DSA(PSA_ALG_SHA_256),
    .hash                      = slh_dsa_sha2_128f_hash,
    .hash_length               = SLH_DSA_SHA2_128F_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_signature_length = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_SHA512
{
    .test_desc                 = "Test psa_sign_hash_with_context with Hash SLH-DSA SHA2-256f\n",
    .type                      = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits                      = 256,
    .data                      = slh_dsa_sha2_256f_key_pair,
    .data_length               = SLH_DSA_SHA2_256F_KEY_PAIR_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_HASH_SLH_DSA(PSA_ALG_SHA_512),
    .hash                      = slh_dsa_sha2_256f_hash,
    .hash_length               = SLH_DSA_SHA2_256F_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_signature_length = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_sign_hash_with_context with deterministic "
                                 "Hash SLH-DSA SHA2-256f\n",
    .type                      = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits                      = 256,
    .data                      = slh_dsa_sha2_256f_key_pair,
    .data_length               = SLH_DSA_SHA2_256F_KEY_PAIR_SIZE,
    .usage_flag                = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
    .alg                       = PSA_ALG_DETERMINISTIC_HASH_SLH_DSA(PSA_ALG_SHA_512),
    .hash                      = slh_dsa_sha2_256f_hash,
    .hash_length               = SLH_DSA_SHA2_256F_HASH_SIZE,
    .context                   = context_foo,
    .context_length            = 3,
    .signature_size            = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_signature_length = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_status           = PSA_SUCCESS
}
#endif
#endif
};
