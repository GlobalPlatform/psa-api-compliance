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
#include "test_c096.h"
#include "test_data.h"

const client_test_t test_c096_crypto_list[] = {
    NULL,
    psa_encapsulate_test,
    psa_encapsulate_negative_test,
    NULL,
};

extern uint32_t g_test_count;
static int32_t valid_test_input_index = -1;

int32_t psa_encapsulate_test(caller_security_t caller __UNUSED)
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
        psa_key_attributes_t key_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t output_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t key = PSA_KEY_ID_NULL;
        psa_key_id_t output_key = OUTPUT_KEY_SENTINEL;
        uint8_t ciphertext[ML_KEM_CIPHERTEXT_MAX_SIZE];
        size_t ciphertext_length = 0;

        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Setup the attributes for the encapsulation key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &key_attributes, check1[i].key_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &key_attributes, check1[i].key_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &key_attributes, check1[i].key_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &key_attributes, check1[i].alg);

        /* Import the encapsulation key into a key slot */
        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &key_attributes,
                                      check1[i].key_data, check1[i].key_data_length, &key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Setup the attributes for the shared secret key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &output_attributes, check1[i].output_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &output_attributes, check1[i].output_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &output_attributes,
                             check1[i].output_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &output_attributes,
                             check1[i].output_alg);

        /* Encapsulate a shared secret key and produce the ciphertext */
        status = val->crypto_function(
            VAL_CRYPTO_ENCAPSULATE, key, check1[i].alg, &output_attributes,
            &output_key, ciphertext, check1[i].ciphertext_size, &ciphertext_length);
        TEST_ASSERT_DUAL(status, check1[i].expected_status[0], check1[i].expected_status[1],
                         TEST_CHECKPOINT_NUM(4));

        if (status == PSA_SUCCESS)
        {
            if (valid_test_input_index < 0)
                valid_test_input_index = i;

            TEST_ASSERT_NOT_EQUAL(output_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(5));
            TEST_ASSERT_EQUAL(ciphertext_length, check1[i].expected_ciphertext_length,
                              TEST_CHECKPOINT_NUM(6));

            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, output_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));
        }
        else
        {
            /* The API must set the output key identifier to null on failure */
            TEST_ASSERT_EQUAL(output_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(8));
        }

        /* Reset the key attributes */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &key_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &output_attributes);

        /* Destroy the encapsulation key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));
    }
    return VAL_STATUS_SUCCESS;
}

int32_t psa_encapsulate_negative_test(caller_security_t caller __UNUSED)
{
    psa_key_attributes_t output_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t output_key = OUTPUT_KEY_SENTINEL;
    uint8_t ciphertext[ML_KEM_CIPHERTEXT_MAX_SIZE];
    size_t ciphertext_length = 0;
    int32_t status;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    val->print(TEST, "Check %d: Test psa_encapsulate with zero key handle\n", g_test_count++);

    /* Reprogram the watchdog timer for each check */
    status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
    TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

    /* Setup valid attributes for the shared secret key */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &output_attributes,
                         check1[valid_test_input_index].output_type);
    val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &output_attributes,
                         check1[valid_test_input_index].output_bits);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &output_attributes,
                         check1[valid_test_input_index].output_usage);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &output_attributes,
                         check1[valid_test_input_index].output_alg);

    status = val->crypto_function(VAL_CRYPTO_ENCAPSULATE, PSA_KEY_ID_NULL,
        check1[valid_test_input_index].alg, &output_attributes, &output_key,
        ciphertext, check1[valid_test_input_index].ciphertext_size, &ciphertext_length);
    TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(3));

    /* The API must set the output key identifier to null on failure */
    TEST_ASSERT_EQUAL(output_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(4));

    val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &output_attributes);

    return VAL_STATUS_SUCCESS;
}
