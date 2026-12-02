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

#include "val_interfaces.h"
#include "test_c094.h"
#include "test_data.h"

const client_test_t test_c094_crypto_list[] = {
    NULL,
    psa_sign_hash_with_context_test,
    psa_sign_hash_with_context_negative_test,
    NULL,
};

extern uint32_t g_test_count;
static int32_t valid_test_input_index = -1;

int32_t psa_sign_hash_with_context_test(caller_security_t caller __UNUSED)
{
    int32_t i, status;
    int32_t num_checks = sizeof(check1) / sizeof(check1[0]);

    if (num_checks == 0)
    {
        val->print(TEST, "No test available for the selected crypto configuration\n", 0);
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);
    }

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    for (i = 0; i < num_checks; i++)
    {
        psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t key;
        uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
        size_t signature_length = 0;
#if defined(ARCH_TEST_ML_DSA) || defined(ARCH_TEST_SLH_DSA)
        uint8_t second_signature[PSA_SIGNATURE_MAX_SIZE];
        size_t second_signature_length = 0;
        int32_t deterministic_hash = 0;
#ifdef ARCH_TEST_ML_DSA
        deterministic_hash = PSA_ALG_IS_DETERMINISTIC_HASH_ML_DSA(check1[i].alg);
#endif
#ifdef ARCH_TEST_SLH_DSA
        deterministic_hash |= PSA_ALG_IS_DETERMINISTIC_HASH_SLH_DSA(check1[i].alg);
#endif
#endif

        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Validate the signature buffer size */
        status = check1[i].signature_size <= sizeof(signature) ?
                 VAL_STATUS_SUCCESS : VAL_STATUS_ERROR;
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Setup attributes for the key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes, check1[i].type);
        if (check1[i].bits != 0)
            val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &attributes, check1[i].bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes, check1[i].alg);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes, check1[i].usage_flag);

        /* Import the key data into the key slot */
        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &attributes, check1[i].data,
                                      check1[i].data_length, &key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

        /* Sign a pre-computed hash with the supplied context */
        status = val->crypto_function(
            VAL_CRYPTO_SIGN_HASH_WITH_CONTEXT, key, check1[i].alg, check1[i].hash,
            check1[i].hash_length, check1[i].context, check1[i].context_length, signature,
            check1[i].signature_size, &signature_length);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(5));

        if (status == PSA_SUCCESS)
        {
            /* Check the signature length and data */
            TEST_ASSERT_EQUAL(signature_length, check1[i].expected_signature_length,
                              TEST_CHECKPOINT_NUM(6));
            if (check1[i].expected_signature != NULL)
                TEST_ASSERT_MEMCMP(signature, check1[i].expected_signature, signature_length,
                                   TEST_CHECKPOINT_NUM(7));

#if defined(ARCH_TEST_ML_DSA) || defined(ARCH_TEST_SLH_DSA)
            if (deterministic_hash != 0)
            {
                /* Deterministic algorithms must produce the same signature */
                status = val->crypto_function(
                    VAL_CRYPTO_SIGN_HASH_WITH_CONTEXT, key, check1[i].alg, check1[i].hash,
                    check1[i].hash_length, check1[i].context, check1[i].context_length,
                    second_signature, sizeof(second_signature), &second_signature_length);
                TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

                TEST_ASSERT_EQUAL(second_signature_length, signature_length,
                                  TEST_CHECKPOINT_NUM(9));
                TEST_ASSERT_MEMCMP(second_signature, signature, signature_length,
                                   TEST_CHECKPOINT_NUM(10));
            }
#endif

            /* Verify the generated signature */
            status = val->crypto_function(
                VAL_CRYPTO_VERIFY_HASH_WITH_CONTEXT, key, check1[i].alg, check1[i].hash,
                check1[i].hash_length, check1[i].context, check1[i].context_length,
                signature, signature_length);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(11));

            if (valid_test_input_index < 0)
                valid_test_input_index = i;
        }
        /* Destroy the key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));
    }

    return VAL_STATUS_SUCCESS;
}

int32_t psa_sign_hash_with_context_negative_test(caller_security_t caller __UNUSED)
{
    int32_t status;
    uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
    size_t signature_length = 0;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    val->print(TEST, "Check %d: Test psa_sign_hash_with_context with zero key handle\n",
               g_test_count++);

    /* Reprogram the watchdog timer for each check */
    status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
    TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

    status = val->crypto_function(
        VAL_CRYPTO_SIGN_HASH_WITH_CONTEXT, PSA_KEY_ID_NULL, check1[valid_test_input_index].alg,
        check1[valid_test_input_index].hash, check1[valid_test_input_index].hash_length,
        check1[valid_test_input_index].context, check1[valid_test_input_index].context_length,
        signature, sizeof(signature), &signature_length);
    TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(3));

    return VAL_STATUS_SUCCESS;
}
