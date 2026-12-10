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
#include "test_c082.h"
#include "test_data.h"

const client_test_t test_c082_crypto_list[] = {
    NULL,
    psa_generate_key_custom_test,
    NULL,
};

int32_t psa_generate_key_custom_test(caller_security_t caller __UNUSED)
{
    int32_t i, status;
    psa_key_type_t get_type;
    size_t get_bits;
    int32_t num_checks = sizeof(check1) / sizeof(check1[0]);
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t get_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key;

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
        /* Initialize custom parameters with the default interpretation */
        psa_custom_key_parameters_t custom = PSA_CUSTOM_KEY_PARAMETERS_INIT;

        val->print(TEST, "Check %d: ", i + 1);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each key-generation check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Set up the attributes for the key to be generated */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes, check1[i].type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &attributes, check1[i].bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes, check1[i].usage_flags);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes, check1[i].alg);

        /* Set the fixed and variable-sized custom production parameters */
        custom.flags = check1[i].custom_flags;
        key = (psa_key_id_t)1;

        /* Generate the key or key pair using custom production parameters */
        status = val->crypto_function(VAL_CRYPTO_GENERATE_KEY_CUSTOM,
                                      &attributes, &custom,
                                      check1[i].custom_data,
                                      check1[i].custom_data_length, &key);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(3));

        if (check1[i].expected_status != PSA_SUCCESS)
        {
            /* The API must set the output key identifier to null on failure */
            TEST_ASSERT_EQUAL(key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(4));
            val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &attributes);
            continue;
        }

        /* Get the generated key meta-data and verify its type and size */
        status = val->crypto_function(VAL_CRYPTO_GET_KEY_ATTRIBUTES, key, &get_attributes);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

        val->crypto_function(VAL_CRYPTO_GET_KEY_TYPE, &get_attributes, &get_type);
        TEST_ASSERT_EQUAL(get_type, check1[i].type, TEST_CHECKPOINT_NUM(6));

        val->crypto_function(VAL_CRYPTO_GET_KEY_BITS, &get_attributes, &get_bits);
        TEST_ASSERT_EQUAL(get_bits, check1[i].bits, TEST_CHECKPOINT_NUM(7));

        /* Reset all attribute objects after use */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &get_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &attributes);

        /* Destroy the generated key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));
    }

    return VAL_STATUS_SUCCESS;
}
