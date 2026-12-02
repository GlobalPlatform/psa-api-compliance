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
#include "pqc_vectors/lms_hss/lms_hss_vectors.h"
#include "pqc_vectors/xmss/xmss_vectors.h"

typedef struct {
    char                    test_desc[75];
    psa_key_type_t          type;
    size_t                  bits;
    const uint8_t          *data;
    size_t                  data_length;
    psa_key_usage_t         usage_flag;
    psa_algorithm_t         alg;
    const uint8_t          *input;
    size_t                  input_length;
    const uint8_t          *context;
    size_t                  context_length;
    const uint8_t          *signature;
    size_t                  signature_length;
    psa_status_t            expected_status;
} test_data;

static const test_data check1[] = {
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN) && \
    defined(ARCH_TEST_SHA256)
{
    .test_desc        = "Test psa_verify_message_with_context with RSA PKCS1v1.5 null context\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .context          = NULL,
    .context_length   = 0,
    .signature        = signature_2,
    .signature_length = 128,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc        = "Test psa_verify_message_with_context with Ed25519 context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = ed25519ctx_key,
    .data_length      = 32,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_EDDSA_CTX,
    .input            = ed25519ctx_message,
    .input_length     = 16,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = ed25519ctx_signature,
    .signature_length = 64,
    .expected_status  = PSA_SUCCESS
},
{
    .test_desc        = "Test psa_verify_message_with_context with Ed448 context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = eddsa_448_keypair,
    .data_length      = 57,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_EDDSA_CTX,
    .input            = eddsa_448_message,
    .input_length     = 1,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = ed448ctx_signature,
    .signature_length = 114,
    .expected_status  = PSA_SUCCESS
},
#endif
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN) && \
    defined(ARCH_TEST_SHA256)
{
    .test_desc        = "Test psa_verify_message_with_context with incorrect usage flag\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_ENCRYPT,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_2,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_NOT_PERMITTED
},
{
    .test_desc        = "Test psa_verify_message_with_context with RSA PSS non-zero context\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PSS(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .context          = context_foo,
    .context_length   = 3,
    .signature        = signature_2,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc        = "Test psa_verify_message_with_context with oversized context\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = ed25519ctx_key,
    .data_length      = 32,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_EDDSA_CTX,
    .input            = ed25519ctx_message,
    .input_length     = 16,
    .context          = invalid_context,
    .context_length   = 256,
    .signature        = ed25519ctx_signature,
    .signature_length = 64,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#if defined(ARCH_TEST_RSA_1024) && defined(ARCH_TEST_RSA_PKCS1V15_SIGN) && \
    defined(ARCH_TEST_SHA256)
{
    .test_desc        = "Test psa_verify_message_with_context with EdDSA and RSA key\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_EDDSA_CTX,
    .input            = ed25519ctx_message,
    .input_length     = 16,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = ed25519ctx_signature,
    .signature_length = 64,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif
{
    .test_desc        = "Test psa_verify_message_with_context with null signature\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data             = ed25519ctx_key,
    .data_length      = 32,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_EDDSA_CTX,
    .input            = ed25519ctx_message,
    .input_length     = 16,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = NULL,
    .signature_length = 0,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},
#endif
#ifdef ARCH_TEST_ML_DSA
{
    .test_desc          = "Test psa_verify_message_with_context with deterministic ML-DSA-44\n",
    .type               = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits               = 128,
    .data               = ml_dsa_seed,
    .data_length        = ML_DSA_SEED_SIZE,
    .usage_flag         = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                = PSA_ALG_DETERMINISTIC_ML_DSA,
    .input              = ml_dsa_message,
    .input_length       = ML_DSA_MESSAGE_SIZE,
    .context            = context_foo,
    .context_length     = 3,
    .signature          = ml_dsa_signature,
    .signature_length   = ML_DSA_44_SIGNATURE_SIZE,
    .expected_status    = PSA_SUCCESS
},
{
    .test_desc          = "Test psa_verify_message_with_context with deterministic ML-DSA-87\n",
    .type               = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits               = 256,
    .data               = ml_dsa_seed,
    .data_length        = ML_DSA_SEED_SIZE,
    .usage_flag         = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                = PSA_ALG_DETERMINISTIC_ML_DSA,
    .input              = ml_dsa_message,
    .input_length       = ML_DSA_MESSAGE_SIZE,
    .context            = context_foo,
    .context_length     = 3,
    .signature          = ml_dsa_signature,
    .signature_length   = ML_DSA_87_SIGNATURE_SIZE,
    .expected_status    = PSA_SUCCESS
},

{
    .test_desc        = "Test psa_verify_message_with_context with oversized "
                        "deterministic context\n",
    .type             = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits             = 128,
    .data             = ml_dsa_seed,
    .data_length      = ML_DSA_SEED_SIZE,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_ML_DSA,
    .input            = ml_dsa_message,
    .input_length     = ML_DSA_MESSAGE_SIZE,
    .context          = ml_dsa_message,
    .context_length   = 256,
    .signature        = ml_dsa_signature,
    .signature_length = ML_DSA_44_SIGNATURE_SIZE,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif
#ifdef ARCH_TEST_SLH_DSA
{
    .test_desc        = "Test psa_verify_message_with_context with deterministic "
                        "SLH-DSA SHA2-128f\n",
    .type             = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits             = 128,
    .data             = slh_dsa_sha2_128f_key_pair,
    .data_length      = SLH_DSA_SHA2_128F_KEY_PAIR_SIZE,
    .usage_flag       = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_SLH_DSA,
    .input            = slh_dsa_sha2_128f_message,
    .input_length     = SLH_DSA_SHA2_128F_MESSAGE_SIZE,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = slh_dsa_sha2_128f_signature,
    .signature_length = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
{
    .test_desc        = "Test psa_verify_message_with_context with deterministic "
                        "SLH-DSA SHA2-256f\n",
    .type             = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits             = 256,
    .data             = slh_dsa_sha2_256f_key_pair,
    .data_length      = SLH_DSA_SHA2_256F_KEY_PAIR_SIZE,
    .usage_flag       = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_SLH_DSA,
    .input            = slh_dsa_sha2_256f_message,
    .input_length     = SLH_DSA_SHA2_256F_MESSAGE_SIZE,
    .context          = context_foo,
    .context_length   = 3,
    .signature        = slh_dsa_sha2_256f_signature,
    .signature_length = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_LMS
{
    .test_desc        = "Test psa_verify_message_with_context with LMS null context\n",
    .type             = PSA_KEY_TYPE_LMS_PUBLIC_KEY,
    .bits             = 256,
    .data             = lms_tc1_public_key,
    .data_length      = LMS_TC1_PUBLIC_KEY_SIZE,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_LMS,
    .input            = lms_tc1_message,
    .input_length     = LMS_TC1_MESSAGE_SIZE,
    .context          = NULL,
    .context_length   = 0,
    .signature        = lms_tc1_signature,
    .signature_length = LMS_TC1_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_HSS
{
    .test_desc        = "Test psa_verify_message_with_context with HSS null context\n",
    .type             = PSA_KEY_TYPE_HSS_PUBLIC_KEY,
    .bits             = 256,
    .data             = hss_tc2_public_key,
    .data_length      = HSS_TC2_PUBLIC_KEY_SIZE,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_HSS,
    .input            = hss_tc2_message,
    .input_length     = HSS_TC2_MESSAGE_SIZE,
    .context          = NULL,
    .context_length   = 0,
    .signature        = hss_tc2_signature,
    .signature_length = HSS_TC2_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_XMSS
{
    .test_desc        = "Test psa_verify_message_with_context with XMSS null context\n",
    .type             = PSA_KEY_TYPE_XMSS_PUBLIC_KEY,
    .bits             = 256,
    .data             = xmss_sha2_10_256_public_key,
    .data_length      = XMSS_SHA2_10_256_PUBLIC_KEY_SIZE,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_XMSS,
    .input            = xmss_sha2_10_256_message,
    .input_length     = XMSS_SHA2_10_256_MESSAGE_SIZE,
    .context          = NULL,
    .context_length   = 0,
    .signature        = xmss_sha2_10_256_signature,
    .signature_length = XMSS_SHA2_10_256_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif
#ifdef ARCH_TEST_XMSS_MT
{
    .test_desc        = "Test psa_verify_message_with_context with XMSSMT null context\n",
    .type             = PSA_KEY_TYPE_XMSS_MT_PUBLIC_KEY,
    .bits             = 256,
    .data             = xmssmt_sha2_20_2_256_public_key,
    .data_length      = XMSSMT_SHA2_20_2_256_PUBLIC_KEY_SIZE,
    .usage_flag       = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_XMSS_MT,
    .input            = xmssmt_sha2_20_2_256_message,
    .input_length     = XMSSMT_SHA2_20_2_256_MESSAGE_SIZE,
    .context          = NULL,
    .context_length   = 0,
    .signature        = xmssmt_sha2_20_2_256_signature,
    .signature_length = XMSSMT_SHA2_20_2_256_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
}
#endif
};
