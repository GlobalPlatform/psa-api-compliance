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
#include "test_c092.h"
#include "test_data.h"

const client_test_t test_c092_crypto_list[] = {
    NULL,
    psa_sign_message_with_context_test,
    psa_sign_message_with_context_negative_test,
    NULL,
};

extern uint32_t g_test_count;
static int32_t valid_test_input_index = -1;

int32_t psa_sign_message_with_context_test(caller_security_t caller __UNUSED)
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

        /* Sign a message with a private key and supplied context */
        status = val->crypto_function(VAL_CRYPTO_SIGN_MESSAGE_WITH_CONTEXT, key,
                                      check1[i].alg, check1[i].input, check1[i].input_length,
                                      check1[i].context, check1[i].context_length, signature,
                                      check1[i].signature_size, &signature_length);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(5));

        if (status == PSA_SUCCESS)
        {
            /* Check the signature length and data */
            TEST_ASSERT_EQUAL(signature_length, check1[i].expected_signature_length,
                              TEST_CHECKPOINT_NUM(6));

            if (check1[i].expected_signature == NULL)
            {
                /* Verify signatures produced by randomized algorithms */
                status = val->crypto_function(
                    VAL_CRYPTO_VERIFY_MESSAGE_WITH_CONTEXT, key, check1[i].alg,
                    check1[i].input, check1[i].input_length, check1[i].context,
                    check1[i].context_length, signature, signature_length);
                TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));
            }
            else
            {
                TEST_ASSERT_MEMCMP(signature, check1[i].expected_signature, signature_length,
                                   TEST_CHECKPOINT_NUM(7));
            }

            if (valid_test_input_index < 0)
                valid_test_input_index = i;
        }

        /* Destroy the key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));
    }

    return VAL_STATUS_SUCCESS;
}

int32_t psa_sign_message_with_context_negative_test(caller_security_t caller __UNUSED)
{
    int32_t i, status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key;
    uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
    size_t signature_length = 0;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    /* Import and destroy a key to obtain an invalid key handle */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes,
                         check1[valid_test_input_index].type);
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
                   "Test psa_sign_message_with_context with zero key handle\n" :
                   "Test psa_sign_message_with_context with invalid key handle\n", 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(4));

        status = val->crypto_function(
            VAL_CRYPTO_SIGN_MESSAGE_WITH_CONTEXT, invalid_key_handles[i],
            check1[valid_test_input_index].alg, check1[valid_test_input_index].input,
            check1[valid_test_input_index].input_length, check1[valid_test_input_index].context,
            check1[valid_test_input_index].context_length, signature,
            sizeof(signature), &signature_length);
        TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(5));
    }

    return VAL_STATUS_SUCCESS;
}
