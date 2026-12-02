/** @file
 * Copyright (c) 2019-2025, Arm Limited or its affiliates. All rights reserved.
 * Copyright 2026 GlobalPlatform, Inc. and contributors
 * SPDX-License-Identifier : Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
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
    psa_key_usage_t         usage_flags;
    psa_algorithm_t         alg;
    psa_algorithm_t         setup_alg;
    const uint8_t          *input;
    size_t                  input_length;
    const uint8_t          *signature;
    size_t                  signature_length;
    psa_status_t            expected_status;
} test_data;

#if ((defined(ARCH_TEST_RSA_1024) && (defined(ARCH_TEST_RSA_PKCS1V15_SIGN) || \
      defined(ARCH_TEST_RSA_PKCS1V15_SIGN_RAW) || defined(ARCH_TEST_SHA256))) || \
      (defined(ARCH_TEST_SHA256) && (defined(ARCH_TEST_DETERMINISTIC_ECDSA) || \
      defined(ARCH_TEST_ECC_CURVE_SECP256R1))) || defined(ARCH_TEST_ML_DSA) || \
      defined(ARCH_TEST_SLH_DSA) || defined(ARCH_TEST_LMS) || defined(ARCH_TEST_HSS) || \
      defined(ARCH_TEST_XMSS) || defined(ARCH_TEST_XMSS_MT))

static const test_data check1[] = {
#ifdef ARCH_TEST_RSA_1024
#ifdef ARCH_TEST_RSA_PKCS1V15_SIGN_RAW
{
    .test_desc        = "Test psa_verify_message - RSA KEY_PAIR PKCS1V15 RAW\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},

{
    .test_desc        = "Test psa_verify_message - RSA Public Key PKCS1V15 RAW\n",
    .type             = PSA_KEY_TYPE_RSA_PUBLIC_KEY,
    .data             = rsa_128_key_data,
    .data_length      = 140,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif

#ifdef ARCH_TEST_RSA_PKCS1V15_SIGN
#ifdef ARCH_TEST_SHA256
{
    .test_desc        = "Test psa_verify_message - RSA KEY_PAIR PKCS1V15 SHA-256\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = NULL,
    .signature_length = 0,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},
#endif
#endif
#endif

#ifdef ARCH_TEST_SHA256
#ifdef ARCH_TEST_DETERMINISTIC_ECDSA
#ifdef ARCH_TEST_ECC_CURVE_SECP256R1
{
    .test_desc        = "Test psa_verify_message - ECDSA KEY_PAIR SECP256R1 SHA-256\n",
    .type             = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
    .data             = ec_keypair_deterministic,
    .data_length      = 32,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_6,
    .signature_length = 64,
    .expected_status  = PSA_SUCCESS
},

{
    .test_desc        = "Test psa_verify_message - ECDSA Public Key SECP256R1 SHA-256\n",
    .type             = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1),
    .data             = ec_key_data,
    .data_length      = 65,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_6,
    .signature_length = 64,
    .expected_status  = PSA_SUCCESS
},
#endif
#endif
#endif

#ifdef ARCH_TEST_RSA_1024
#ifdef ARCH_TEST_RSA_PKCS1V15_SIGN_RAW
{
    .test_desc        = "Test psa_verify_message - Small output buffer\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 127,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},

#ifdef ARCH_TEST_SHA256
{
    .test_desc        = "Test psa_verify_message - Invalid algorithm\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_SHA_256,
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif

#ifdef ARCH_TEST_AES_128
{
    .test_desc        = "Test psa_verify_message - Invalid key type (AES Key)\n",
    .type             = PSA_KEY_TYPE_AES,
    .data             = key_data,
    .data_length      = AES_16B_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},
#endif

{
    .test_desc        = "Test psa_verify_message - Invalid usage\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_ENCRYPT,
    .alg              = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_NOT_PERMITTED
},

{
    .test_desc        = "Test psa_verify_message - Wrong message size\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
    .input            = &hash_input,
    .input_length     = sizeof(hash_input)-1,
    .signature        = signature_4,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_ARGUMENT
},

{
    .test_desc        = "Test psa_verify_message - Wrong signature\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4_invalid,
    .signature_length = 128,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},

{
    .test_desc        = "Test psa_verify_message - Wrong signature size\n",
    .type             = PSA_KEY_TYPE_RSA_KEY_PAIR,
    .data             = rsa_128_key_pair,
    .data_length      = 610,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
    .input            = &hash_input,
    .input_length     = sizeof(hash_input),
    .signature        = signature_4,
    .signature_length = 129,
    .expected_status  = PSA_ERROR_INVALID_SIGNATURE
},
#endif
#endif

#ifdef ARCH_TEST_TWISTED_EDWARDS
{
    .test_desc                 = "Test psa_verify_message - EDDSA  Ed25519\n",
    .type                      = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data                      = eddsa_25519_pubkey,
    .data_length               = 32,
    .usage_flags               = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                       = PSA_ALG_PURE_EDDSA,
    .input                     = eddsa_25519_message,
    .input_length              = 1,
    .signature                 = eddsa_25519_signature,
    .signature_length          = 64,
    .expected_status           = PSA_SUCCESS
},
{
    .test_desc                 = "Test psa_verify_message - Eddsa25519ph\n",
    .type                      = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data                      = eddsa_25519ph_keypair,
    .data_length               = 32,
    .usage_flags               = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                       = PSA_ALG_ED25519PH,
    .input                     = eddsa_25519ph_message,
    .input_length              = 3,
    .signature                 = eddsa_25519ph_signature,
    .signature_length          = 64,
    .expected_status           = PSA_SUCCESS,
},
{
    .test_desc                 = "Test psa_verify_message - EDDSA  448PH\n",
    .type                      = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_TWISTED_EDWARDS),
    .data                      = eddsa_448ph_pubkey,
    .data_length               = 57,
    .usage_flags               = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                       = PSA_ALG_ED448PH,
    .input                     = eddsa_448ph_message,
    .input_length              = 3,
    .signature                 = eddsa_448ph_signature,
    .signature_length          = 114,
    .expected_status           = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_ML_DSA
{
    .test_desc          = "Test psa_verify_message - Deterministic ML-DSA-44\n",
    .type               = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits               = 128,
    .data               = ml_dsa_seed,
    .data_length        = ML_DSA_SEED_SIZE,
    .usage_flags        = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                = PSA_ALG_DETERMINISTIC_ML_DSA,
    .input              = ml_dsa_message,
    .input_length       = ML_DSA_MESSAGE_SIZE,
    .signature          = ml_dsa_signature,
    .signature_length   = ML_DSA_44_SIGNATURE_SIZE,
    .expected_status    = PSA_SUCCESS
},
{
    .test_desc          = "Test psa_verify_message - Deterministic ML-DSA-87\n",
    .type               = PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
    .bits               = 256,
    .data               = ml_dsa_seed,
    .data_length        = ML_DSA_SEED_SIZE,
    .usage_flags        = PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg                = PSA_ALG_DETERMINISTIC_ML_DSA,
    .input              = ml_dsa_message,
    .input_length       = ML_DSA_MESSAGE_SIZE,
    .signature          = ml_dsa_signature,
    .signature_length   = ML_DSA_87_SIGNATURE_SIZE,
    .expected_status    = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_SLH_DSA
{
    .test_desc        = "Test psa_verify_message - Deterministic SLH-DSA SHA2-128f\n",
    .type             = PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits             = 128,
    .data             = slh_dsa_sha2_128f_public_key,
    .data_length      = SLH_DSA_SHA2_128F_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_SLH_DSA,
    .input            = slh_dsa_sha2_128f_message,
    .input_length     = SLH_DSA_SHA2_128F_MESSAGE_SIZE,
    .signature        = slh_dsa_sha2_128f_expected_signature,
    .signature_length = SLH_DSA_SHA2_128F_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
{
    .test_desc        = "Test psa_verify_message - Deterministic SLH-DSA SHA2-256f\n",
    .type             = PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY(PSA_SLH_DSA_FAMILY_SHA2_F),
    .bits             = 256,
    .data             = slh_dsa_sha2_256f_public_key,
    .data_length      = SLH_DSA_SHA2_256F_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_DETERMINISTIC_SLH_DSA,
    .input            = slh_dsa_sha2_256f_message,
    .input_length     = SLH_DSA_SHA2_256F_MESSAGE_SIZE,
    .signature        = slh_dsa_sha2_256f_expected_signature,
    .signature_length = SLH_DSA_SHA2_256F_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_LMS
{
    .test_desc        = "Test psa_verify_message - LMS algorithm\n",
    .type             = PSA_KEY_TYPE_LMS_PUBLIC_KEY,
    .bits             = 256,
    .data             = lms_tc1_public_key,
    .data_length      = LMS_TC1_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_LMS,
    .input            = lms_tc1_message,
    .input_length     = LMS_TC1_MESSAGE_SIZE,
    .signature        = lms_tc1_signature,
    .signature_length = LMS_TC1_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_HSS
{
    .test_desc        = "Test psa_verify_message - HSS algorithm\n",
    .type             = PSA_KEY_TYPE_HSS_PUBLIC_KEY,
    .bits             = 256,
    .data             = hss_tc2_public_key,
    .data_length      = HSS_TC2_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_HSS,
    .input            = hss_tc2_message,
    .input_length     = HSS_TC2_MESSAGE_SIZE,
    .signature        = hss_tc2_signature,
    .signature_length = HSS_TC2_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_XMSS
{
    .test_desc        = "Test psa_verify_message - XMSS algorithm\n",
    .type             = PSA_KEY_TYPE_XMSS_PUBLIC_KEY,
    .bits             = 256,
    .data             = xmss_sha2_10_256_public_key,
    .data_length      = XMSS_SHA2_10_256_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_XMSS,
    .input            = xmss_sha2_10_256_message,
    .input_length     = XMSS_SHA2_10_256_MESSAGE_SIZE,
    .signature        = xmss_sha2_10_256_signature,
    .signature_length = XMSS_SHA2_10_256_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
},
#endif

#ifdef ARCH_TEST_XMSS_MT
{
    .test_desc        = "Test psa_verify_message - XMSSMT algorithm\n",
    .type             = PSA_KEY_TYPE_XMSS_MT_PUBLIC_KEY,
    .bits             = 256,
    .data             = xmssmt_sha2_20_2_256_public_key,
    .data_length      = XMSSMT_SHA2_20_2_256_PUBLIC_KEY_SIZE,
    .usage_flags      = PSA_KEY_USAGE_VERIFY_MESSAGE,
    .alg              = PSA_ALG_XMSS_MT,
    .input            = xmssmt_sha2_20_2_256_message,
    .input_length     = XMSSMT_SHA2_20_2_256_MESSAGE_SIZE,
    .signature        = xmssmt_sha2_20_2_256_signature,
    .signature_length = XMSSMT_SHA2_20_2_256_SIGNATURE_SIZE,
    .expected_status  = PSA_SUCCESS
}
#endif

};
#endif
