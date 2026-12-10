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
#include "pqc_vectors/ml_kem/ml_kem_vectors.h"

#define OUTPUT_KEY_SENTINEL            ((psa_key_id_t)1)
#define ML_KEM_CIPHERTEXT_MAX_SIZE     1568
#define ML_KEM_SHARED_SECRET_BITS      256
#define DERIVED_SECRET_SIZE            32

typedef struct {
    char                    test_desc[75];
    psa_key_type_t          key_type;
    size_t                  key_bits;
    const uint8_t          *key_data;
    size_t                  key_data_length;
    psa_key_usage_t         key_usage;
    psa_algorithm_t         alg;
    psa_algorithm_t         decapsulation_alg;
    psa_algorithm_t         kdf_alg;
    psa_key_type_t          output_type;
    size_t                  output_bits;
    psa_key_usage_t         output_usage;
    size_t                  ciphertext_size;
    uint8_t                 corrupt_ciphertext;
    psa_status_t            expected_status[2];
} test_data;

static const test_data check1[] = {
#if defined(ARCH_TEST_ML_KEM) && defined(ARCH_TEST_HKDF) && defined(ARCH_TEST_SHA256)
{
    .test_desc          = "Test psa_decapsulate with ML-KEM-512 key pair\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_SUCCESS, PSA_SUCCESS}
},
{
    .test_desc          = "Test psa_decapsulate with ML-KEM-768 key pair\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 768,
    .key_data           = ml_kem_768_key_pair,
    .key_data_length    = ML_KEM_768_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_SUCCESS, PSA_SUCCESS}
},
{
    .test_desc          = "Test psa_decapsulate with modified ciphertext\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .corrupt_ciphertext = 1,
    .expected_status    = {PSA_SUCCESS, PSA_SUCCESS}
},

{
    .test_desc          = "Test psa_decapsulate with invalid algorithm\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ECDH,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc          = "Test psa_decapsulate with ML-KEM public key\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY,
    .key_bits           = 512,
    .key_data           = ml_kem_512_public_key,
    .key_data_length    = ML_KEM_512_PUBLIC_KEY_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc          = "Test psa_decapsulate without decrypt usage\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_ERROR_NOT_PERMITTED, PSA_ERROR_NOT_PERMITTED}
},
{
    .test_desc          = "Test psa_decapsulate with invalid shared-secret key type\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_RAW_DATA,
    .output_bits        = ML_KEM_SHARED_SECRET_BITS,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
},
{
    .test_desc          = "Test psa_decapsulate with invalid shared-secret key size\n",
    .key_type           = PSA_KEY_TYPE_ML_KEM_KEY_PAIR,
    .key_bits           = 512,
    .key_data           = ml_kem_512_key_pair,
    .key_data_length    = ML_KEM_512_KEY_PAIR_SIZE,
    .key_usage          = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
    .alg                = PSA_ALG_ML_KEM,
    .decapsulation_alg  = PSA_ALG_ML_KEM,
    .kdf_alg            = PSA_ALG_HKDF(PSA_ALG_SHA_256),
    .output_type        = PSA_KEY_TYPE_DERIVE,
    .output_bits        = 128,
    .output_usage       = PSA_KEY_USAGE_DERIVE,
    .ciphertext_size    = PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
                              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512, PSA_ALG_ML_KEM),
    .expected_status    = {PSA_ERROR_INVALID_ARGUMENT, PSA_ERROR_NOT_SUPPORTED}
}
#endif
};
