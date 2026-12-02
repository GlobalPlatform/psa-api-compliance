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
#include "test_c093.h"
#include "test_data.h"

const client_test_t test_c093_crypto_list[] = {
    NULL,
    psa_verify_message_with_context_test,
    psa_verify_message_with_context_negative_test,
    NULL,
};

extern uint32_t g_test_count;
static int32_t valid_test_input_index = -1;

int32_t psa_verify_message_with_context_test(caller_security_t caller __UNUSED)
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
        const uint8_t *signature = check1[i].signature;
        size_t signature_length = check1[i].signature_length;
#if defined(ARCH_TEST_ML_DSA) || defined(ARCH_TEST_SLH_DSA)
        uint8_t *generated_signature = NULL;
        size_t generated_signature_size = 0;
#endif

        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Setup attributes for the key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes, check1[i].type);
        if (check1[i].bits != 0)
            val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &attributes, check1[i].bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes, check1[i].alg);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes, check1[i].usage_flag);

        /* Import the key data into the key slot */
        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &attributes, check1[i].data,
                                      check1[i].data_length, &key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

#ifdef ARCH_TEST_ML_DSA
        if (check1[i].alg == PSA_ALG_DETERMINISTIC_ML_DSA)
        {
            generated_signature = ml_dsa_signature;
            generated_signature_size = sizeof(ml_dsa_signature);
        }
#endif
#ifdef ARCH_TEST_SLH_DSA
        if (check1[i].alg == PSA_ALG_DETERMINISTIC_SLH_DSA)
        {
            generated_signature = check1[i].bits == 128 ?
                                  slh_dsa_sha2_128f_signature :
                                  slh_dsa_sha2_256f_signature;
            generated_signature_size = check1[i].bits == 128 ?
                                       SLH_DSA_SHA2_128F_SIGNATURE_SIZE :
                                       SLH_DSA_SHA2_256F_SIGNATURE_SIZE;
        }
#endif

#if defined(ARCH_TEST_ML_DSA) || defined(ARCH_TEST_SLH_DSA)
        if ((generated_signature != NULL) && (check1[i].expected_status == PSA_SUCCESS))
        {
            /* Generate a signature with the supplied context for verification */
            status = val->crypto_function(
                VAL_CRYPTO_SIGN_MESSAGE_WITH_CONTEXT, key, check1[i].alg, check1[i].input,
                check1[i].input_length, check1[i].context, check1[i].context_length,
                generated_signature, generated_signature_size, &signature_length);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

            signature = generated_signature;
        }
#endif

        /* Verify message signature with the supplied context */
        status = val->crypto_function(VAL_CRYPTO_VERIFY_MESSAGE_WITH_CONTEXT, key, check1[i].alg,
                                      check1[i].input, check1[i].input_length, check1[i].context,
                                      check1[i].context_length, signature, signature_length);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(5));

        if ((status == PSA_SUCCESS) && (valid_test_input_index < 0))
            valid_test_input_index = i;

        /* Destroy the key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));
    }

    return VAL_STATUS_SUCCESS;
}

int32_t psa_verify_message_with_context_negative_test(caller_security_t caller __UNUSED)
{
    int32_t i, status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    /* Import and destroy a key to obtain an invalid key handle */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes,
                         check1[valid_test_input_index].type);
    if (check1[valid_test_input_index].bits != 0)
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &attributes,
                             check1[valid_test_input_index].bits);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes,
                         check1[valid_test_input_index].alg);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes,
                         check1[valid_test_input_index].usage_flag);
    status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &attributes,
                                  check1[valid_test_input_index].data,
                                  check1[valid_test_input_index].data_length, &key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(2));

    status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

    const psa_key_id_t invalid_key_handles[] = { PSA_KEY_ID_NULL, key };

    for (i = 0; i < 2; i++)
    {
        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, i == 0 ?
                   "Test psa_verify_message_with_context with zero key handle\n" :
                   "Test psa_verify_message_with_context with invalid key handle\n", 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(4));

        status = val->crypto_function(
            VAL_CRYPTO_VERIFY_MESSAGE_WITH_CONTEXT, invalid_key_handles[i],
            check1[valid_test_input_index].alg, check1[valid_test_input_index].input,
            check1[valid_test_input_index].input_length, check1[valid_test_input_index].context,
            check1[valid_test_input_index].context_length, check1[valid_test_input_index].signature,
            check1[valid_test_input_index].signature_length);
        TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(5));
    }

    return VAL_STATUS_SUCCESS;
}
