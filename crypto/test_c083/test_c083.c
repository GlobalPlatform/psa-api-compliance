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
#include "test_c083.h"
#include "test_data.h"

const client_test_t test_c083_crypto_list[] = {
    NULL,
    psa_key_derivation_output_key_custom_test,
    NULL,
};

static int32_t provide_derivation_inputs(psa_key_derivation_operation_t *operation,
                                         psa_algorithm_t alg, psa_key_id_t input_key)
{
    int32_t status;

    if (PSA_ALG_IS_HKDF(alg))
    {
        status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, operation,
                                      PSA_KEY_DERIVATION_INPUT_SALT, derivation_salt,
                                      sizeof(derivation_salt));
        if (status != PSA_SUCCESS)
        {
            return status;
        }

        status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_KEY, operation,
                                      PSA_KEY_DERIVATION_INPUT_SECRET, input_key);
        if (status != PSA_SUCCESS)
        {
            return status;
        }

        return val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, operation,
                                    PSA_KEY_DERIVATION_INPUT_INFO, derivation_info,
                                    sizeof(derivation_info));
    }

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, operation,
                                  PSA_KEY_DERIVATION_INPUT_SEED, derivation_seed,
                                  sizeof(derivation_seed));
    if (status != PSA_SUCCESS)
    {
        return status;
    }

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_KEY, operation,
                                  PSA_KEY_DERIVATION_INPUT_SECRET, input_key);
    if (status != PSA_SUCCESS)
    {
        return status;
    }

    return val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, operation,
                                PSA_KEY_DERIVATION_INPUT_LABEL, derivation_label,
                                sizeof(derivation_label));
}

int32_t psa_key_derivation_output_key_custom_test(caller_security_t caller __UNUSED)
{
    int32_t i, status;
    psa_key_type_t get_type;
    size_t get_bits;
    int32_t num_checks = sizeof(check1) / sizeof(check1[0]);
    psa_key_id_t input_key;
    psa_key_id_t derived_key;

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
        psa_key_attributes_t input_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t derived_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t get_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
        psa_custom_key_parameters_t custom = PSA_CUSTOM_KEY_PARAMETERS_INIT;

        val->print(TEST, "Check %d: ", i + 1);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each key-derivation check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Set up the attributes used to import the derivation secret */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &input_attributes, PSA_KEY_TYPE_DERIVE);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &input_attributes,
                             PSA_KEY_USAGE_DERIVE);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &input_attributes,
                             check1[i].kdf_alg);

        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &input_attributes, derivation_secret,
                                      sizeof(derivation_secret), &input_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Set up the key derivation operation and provide all required inputs */
        status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_SETUP, &operation,
                                      check1[i].kdf_alg);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

        status = provide_derivation_inputs(&operation, check1[i].kdf_alg, input_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

        /* Set up the attributes for the derived key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &derived_attributes, check1[i].derived_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &derived_attributes, check1[i].derived_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &derived_attributes,
                             check1[i].derived_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &derived_attributes,
                             check1[i].derived_alg);

        /* Set the fixed and variable-sized custom production parameters */
        custom.flags = check1[i].custom_flags;
        derived_key = (psa_key_id_t)1;

        /* Derive a key using custom production parameters */
        status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_OUTPUT_KEY_CUSTOM,
                                      &derived_attributes, &operation, &custom,
                                      check1[i].custom_data,
                                      check1[i].custom_data_length, &derived_key);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(6));

        /* Abort the key derivation operation after producing the output key */
        status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_ABORT, &operation);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

        if (check1[i].expected_status != PSA_SUCCESS)
        {
            /* The API must set the output key identifier to null on failure */
            TEST_ASSERT_EQUAL(derived_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(8));
        }
        else
        {
            /* Get the derived key metadata and verify its type and size */
            status = val->crypto_function(VAL_CRYPTO_GET_KEY_ATTRIBUTES, derived_key,
                                          &get_attributes);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));

            val->crypto_function(VAL_CRYPTO_GET_KEY_TYPE, &get_attributes, &get_type);
            TEST_ASSERT_EQUAL(get_type, check1[i].derived_type, TEST_CHECKPOINT_NUM(10));

            val->crypto_function(VAL_CRYPTO_GET_KEY_BITS, &get_attributes, &get_bits);
            TEST_ASSERT_EQUAL(get_bits, check1[i].derived_bits, TEST_CHECKPOINT_NUM(11));

            /* Destroy the derived key */
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, derived_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));
        }

        /* Destroy the imported derivation key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, input_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(13));

        /* Reset all attribute objects after use */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &get_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &derived_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &input_attributes);
    }

    return VAL_STATUS_SUCCESS;
}
