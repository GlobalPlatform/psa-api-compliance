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
#include "test_c097.h"
#include "test_data.h"

const client_test_t test_c097_crypto_list[] = {
    NULL,
    psa_decapsulate_test,
    psa_decapsulate_negative_test,
    NULL,
};

extern uint32_t g_test_count;
static int32_t valid_test_input_index = -1;

/* Derive comparable key material from an encapsulated or decapsulated secret */
static int32_t derive_key_material(psa_key_id_t secret_key, psa_algorithm_t kdf_alg,
                                   uint8_t *output)
{
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    int32_t status, abort_status;

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_SETUP, &operation, kdf_alg);
    if (status != PSA_SUCCESS)
        return status;

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, &operation,
                                  PSA_KEY_DERIVATION_INPUT_SALT, input_bytes_data,
                                  INPUT_BYTES_DATA_LEN);
    if (status != PSA_SUCCESS)
        goto exit;

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_KEY, &operation,
                                  PSA_KEY_DERIVATION_INPUT_SECRET, secret_key);
    if (status != PSA_SUCCESS)
        goto exit;

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, &operation,
                                  PSA_KEY_DERIVATION_INPUT_INFO, input_bytes_data,
                                  INPUT_BYTES_DATA_LEN);
    if (status != PSA_SUCCESS)
        goto exit;

    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_OUTPUT_BYTES, &operation,
                                  output, DERIVED_SECRET_SIZE);

exit:
    abort_status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_ABORT, &operation);
    return status == PSA_SUCCESS ? abort_status : status;
}

int32_t psa_decapsulate_test(caller_security_t caller __UNUSED)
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
        psa_key_attributes_t encapsulated_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t decapsulated_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t key = PSA_KEY_ID_NULL;
        psa_key_id_t encapsulated_key = PSA_KEY_ID_NULL;
        psa_key_id_t decapsulated_key = OUTPUT_KEY_SENTINEL;
        uint8_t ciphertext[ML_KEM_CIPHERTEXT_MAX_SIZE];
        uint8_t encapsulated_secret[DERIVED_SECRET_SIZE], decapsulated_secret[DERIVED_SECRET_SIZE];
        size_t ciphertext_length = 0;

        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Setup the attributes for the decapsulation key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &key_attributes, check1[i].key_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &key_attributes, check1[i].key_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &key_attributes, check1[i].key_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &key_attributes, check1[i].alg);

        /* Import the decapsulation key into a key slot */
        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &key_attributes, check1[i].key_data,
                                      check1[i].key_data_length, &key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Setup valid attributes for the encapsulated shared secret */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &encapsulated_attributes,
                             PSA_KEY_TYPE_DERIVE);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &encapsulated_attributes,
                             ML_KEM_SHARED_SECRET_BITS);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &encapsulated_attributes,
                             check1[i].output_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &encapsulated_attributes,
                             check1[i].kdf_alg);

        /* Encapsulate a shared secret and produce the ciphertext */
        status = val->crypto_function(
            VAL_CRYPTO_ENCAPSULATE, key, check1[i].alg, &encapsulated_attributes,
            &encapsulated_key, ciphertext, check1[i].ciphertext_size, &ciphertext_length);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

        if (valid_test_input_index < 0)
            valid_test_input_index = i;

        if (check1[i].corrupt_ciphertext)
            ciphertext[0] ^= 1;

        /* Setup the attributes for the decapsulated shared secret */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &decapsulated_attributes,
                             check1[i].output_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &decapsulated_attributes,
                             check1[i].output_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &decapsulated_attributes,
                             check1[i].output_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &decapsulated_attributes,
                             check1[i].kdf_alg);

        /* Decapsulate the shared secret from the ciphertext */
        status = val->crypto_function(VAL_CRYPTO_DECAPSULATE, key, check1[i].decapsulation_alg,
                                      ciphertext, ciphertext_length, &decapsulated_attributes,
                                      &decapsulated_key);
        TEST_ASSERT_DUAL(status, check1[i].expected_status[0], check1[i].expected_status[1],
                         TEST_CHECKPOINT_NUM(5));

        if (status == PSA_SUCCESS)
        {
            TEST_ASSERT_NOT_EQUAL(decapsulated_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(6));

            /* Derive and compare key material from both shared secrets */
            status = derive_key_material(encapsulated_key, check1[i].kdf_alg, encapsulated_secret);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

            status = derive_key_material(decapsulated_key, check1[i].kdf_alg, decapsulated_secret);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

            if (check1[i].corrupt_ciphertext)
            {
                status = memcmp(encapsulated_secret, decapsulated_secret, DERIVED_SECRET_SIZE);
                TEST_ASSERT_NOT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));
            }
            else
            {
                TEST_ASSERT_MEMCMP(encapsulated_secret, decapsulated_secret,
                                   DERIVED_SECRET_SIZE, TEST_CHECKPOINT_NUM(10));
            }

            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, decapsulated_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(11));
        }
        else
        {
            /* The API must set the output key identifier to null on failure */
            TEST_ASSERT_EQUAL(decapsulated_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(12));
        }

        /* Destroy all keys and reset all attributes */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, encapsulated_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(13));

        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(14));

        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &key_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &encapsulated_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &decapsulated_attributes);
    }
    return VAL_STATUS_SUCCESS;
}

int32_t psa_decapsulate_negative_test(caller_security_t caller __UNUSED)
{
    psa_key_attributes_t key_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t encapsulated_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    psa_key_id_t encapsulated_key = PSA_KEY_ID_NULL;
    psa_key_id_t decapsulated_key = OUTPUT_KEY_SENTINEL;
    uint8_t ciphertext[ML_KEM_CIPHERTEXT_MAX_SIZE];
    size_t ciphertext_length = 0;
    int32_t status;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

    /* Initialize the PSA Crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    val->print(TEST, "Check %d: Test psa_decapsulate with zero key handle\n", g_test_count++);

    /* Reprogram the watchdog timer for each check */
    status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
    TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

    /* Setup and import a valid encapsulation key */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &key_attributes,
                         check1[valid_test_input_index].key_type);
    val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &key_attributes,
                         check1[valid_test_input_index].key_bits);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &key_attributes,
                         check1[valid_test_input_index].key_usage);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &key_attributes,
                         check1[valid_test_input_index].alg);

    status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &key_attributes,
                                  check1[valid_test_input_index].key_data,
                                  check1[valid_test_input_index].key_data_length, &key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

    /* Setup valid attributes for the shared secret */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &encapsulated_attributes, PSA_KEY_TYPE_DERIVE);
    val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &encapsulated_attributes,
                         ML_KEM_SHARED_SECRET_BITS);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &encapsulated_attributes,
                         check1[valid_test_input_index].output_usage);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &encapsulated_attributes,
                         check1[valid_test_input_index].kdf_alg);

    status = val->crypto_function(
        VAL_CRYPTO_ENCAPSULATE, key, check1[valid_test_input_index].alg,
        &encapsulated_attributes, &encapsulated_key, ciphertext,
        check1[valid_test_input_index].ciphertext_size, &ciphertext_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

    status = val->crypto_function(VAL_CRYPTO_DECAPSULATE, PSA_KEY_ID_NULL,
                                  check1[valid_test_input_index].alg, ciphertext, ciphertext_length,
                                  &encapsulated_attributes, &decapsulated_key);
    TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(5));

    /* The API must set the output key identifier to null on failure */
    TEST_ASSERT_EQUAL(decapsulated_key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(6));

    /* Destroy all keys and reset all attributes */
    status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, encapsulated_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

    status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

    val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &key_attributes);
    val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &encapsulated_attributes);

    return VAL_STATUS_SUCCESS;
}
