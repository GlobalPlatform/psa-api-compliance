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
#include "test_c086.h"
#include "test_data.h"

const client_test_t test_c086_crypto_list[] = {
    NULL,
    psa_wrap_unwrap_key_test,
    NULL,
};

int32_t psa_wrap_unwrap_key_test(caller_security_t caller __UNUSED)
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
        psa_key_attributes_t kek_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t dek_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_attributes_t unwrap_attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t kek = PSA_KEY_ID_NULL;
        psa_key_id_t second_kek = PSA_KEY_ID_NULL;
        psa_key_id_t dek = PSA_KEY_ID_NULL;
        psa_key_id_t unwrapped_dek = PSA_KEY_ID_NULL;
        uint8_t wrapped_key[WRAPPED_KEY_BUFFER_SIZE];
        uint8_t ciphertext[CIPHER_BUFFER_SIZE];
        uint8_t plaintext[CIPHER_BUFFER_SIZE];
        size_t wrapped_key_length, ciphertext_length, plaintext_length;

        val->print(TEST, "Check %d: ", i + 1);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Set up and generate the key encryption key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &kek_attributes, check1[i].kek_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &kek_attributes, check1[i].kek_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &kek_attributes, check1[i].kek_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &kek_attributes,
                             check1[i].kek_policy_alg);
        status = val->crypto_function(VAL_CRYPTO_GENERATE_KEY, &kek_attributes, &kek);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Generate a second KEK when testing authentication failure */
        if (check1[i].use_second_kek)
        {
            status = val->crypto_function(VAL_CRYPTO_GENERATE_KEY, &kek_attributes, &second_kek);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));
        }

        /* Set up and generate the data encryption key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &dek_attributes, check1[i].dek_type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &dek_attributes, check1[i].dek_bits);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &dek_attributes, check1[i].dek_usage);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &dek_attributes, check1[i].dek_alg);
        status = val->crypto_function(VAL_CRYPTO_GENERATE_KEY, &dek_attributes, &dek);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

        /* Encrypt plaintext using the original DEK */
        status = val->crypto_function(VAL_CRYPTO_CIPHER_ENCRYPT, dek, check1[i].dek_alg,
                                      input_bytes_data, INPUT_BYTES_DATA_LEN, ciphertext,
                                      sizeof(ciphertext), &ciphertext_length);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

        /* Wrap the DEK using the KEK */
        status = val->crypto_function(VAL_CRYPTO_WRAP_KEY, kek, check1[i].wrap_alg, dek,
                                      wrapped_key, sizeof(wrapped_key), &wrapped_key_length);
        TEST_ASSERT_EQUAL(status, check1[i].expected_wrap_status, TEST_CHECKPOINT_NUM(7));

        if (status == PSA_SUCCESS)
        {
            /* Destroy the original DEK before unwrapping it into a new key slot */
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, dek);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));
            dek = PSA_KEY_ID_NULL;

            /* Set up the attributes for the unwrapped DEK */
            val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &unwrap_attributes, check1[i].dek_type);
            val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &unwrap_attributes,
                                 check1[i].unwrap_bits);
            val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &unwrap_attributes,
                                 PSA_KEY_USAGE_DECRYPT);
            val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &unwrap_attributes,
                                 check1[i].dek_alg);

            /* Unwrap with the selected KEK */
            unwrapped_dek = INVALID_KEY_SLOT;
            status = val->crypto_function(VAL_CRYPTO_UNWRAP_KEY, &unwrap_attributes,
                check1[i].use_second_kek ? second_kek : kek, check1[i].wrap_alg,
                wrapped_key, wrapped_key_length, &unwrapped_dek);
            TEST_ASSERT_EQUAL(status, check1[i].expected_unwrap_status, TEST_CHECKPOINT_NUM(9));

            if (status == PSA_SUCCESS)
            {
                /* Decrypt with the unwrapped DEK and compare against the original plaintext */
                status = val->crypto_function(VAL_CRYPTO_CIPHER_DECRYPT, unwrapped_dek,
                                              check1[i].dek_alg, ciphertext, ciphertext_length,
                                              plaintext, sizeof(plaintext), &plaintext_length);
                TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(10));
                TEST_ASSERT_EQUAL(plaintext_length, INPUT_BYTES_DATA_LEN, TEST_CHECKPOINT_NUM(11));
                TEST_ASSERT_MEMCMP(plaintext, input_bytes_data, INPUT_BYTES_DATA_LEN,
                                   TEST_CHECKPOINT_NUM(12));
            }
            else
            {
                /* The API must set the output key identifier to null on failure */
                TEST_ASSERT_EQUAL(unwrapped_dek, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(13));
            }
        }

        /* Destroy all keys that remain allocated */
        if (unwrapped_dek != PSA_KEY_ID_NULL)
        {
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, unwrapped_dek);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(14));
        }
        if (dek != PSA_KEY_ID_NULL)
        {
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, dek);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(15));
        }
        if (second_kek != PSA_KEY_ID_NULL)
        {
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, second_kek);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(16));
        }
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, kek);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(17));

        /* Reset the attribute objects after use */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &unwrap_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &dek_attributes);
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &kek_attributes);
    }

    return VAL_STATUS_SUCCESS;
}
