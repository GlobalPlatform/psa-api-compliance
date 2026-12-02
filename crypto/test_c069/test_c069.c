/** @file
 * Copyright (c) 2024-2025, Arm Limited or its affiliates. All rights reserved.
 * Copyright 2026 GlobalPlatform, Inc. and contributors
 * SPDX-License-Identifier : Apache-2.0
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
#include "test_c069.h"
#include "test_data.h"

const client_test_t test_c069_crypto_list[] = {
    NULL,
    psa_pake_setup_test,
    psa_pake_setup_negative_test,
    NULL,
};

extern  uint32_t g_test_count;
static int32_t  valid_test_input_index = -1;

int32_t psa_pake_setup_test(caller_security_t caller __UNUSED)
{
    int                            num_checks = sizeof(check1)/sizeof(check1[0]);
    int32_t                        i, status;
    psa_key_attributes_t           attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t           pw_attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_pake_cipher_suite_t        cipher_suite = PSA_PAKE_CIPHER_SUITE_INIT;
    psa_pake_operation_t           operation = PSA_PAKE_OPERATION_INIT;
    psa_key_id_t                   key, pw_key;
    psa_key_derivation_operation_t h2e_kdf = PSA_KEY_DERIVATION_OPERATION_INIT;

    if (num_checks == 0)
    {
        val->print(TEST, "No test available for the selected crypto configuration\n", 0);
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);
    }

    /* Initialize the PSA crypto library*/
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    for (i = 0; i < num_checks; i++)
    {
        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        val->crypto_function(VAL_CRYPTO_PAKE_OPERATION_INIT,
                             &operation);

        /* Setting up the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Setup the attributes for the key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE,
                             &attributes,
                             check1[i].type);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS,
                             &attributes,
                             check1[i].usage_flag);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM,
                             &attributes,
                             check1[i].alg);

        /* Setup cipher_suite object parameters */
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_ALGORITHM,
                             &cipher_suite,
                             check1[i].alg);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_PRIMITIVE,
                             &cipher_suite,
                            check1[i].pake_primitive);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_KEY_CONFIRMATION,
                             &cipher_suite,
                             check1[i].key_confirmation);

    /* For WPA3-SAE group-dependent-hash (GDH) variant, derive the PAKE key from password input */
        if (PSA_ALG_IS_WPA3_SAE(check1[i].alg) && check1[i].type != PSA_KEY_TYPE_PASSWORD)
        {
            /* Set the output key size for derived WPA3-SAE key */
            psa_set_key_bits(&attributes, 256);

            /* Configure attributes for the password key used in H2E */
            val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE,
                             &pw_attr, PSA_KEY_TYPE_PASSWORD);
            val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS,
                             &pw_attr, PSA_KEY_USAGE_DERIVE);
            val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM,
                             &pw_attr, PSA_ALG_WPA3_SAE_H2E(PSA_ALG_SHA_256));

            /* Import test password as a PSA password key */
            status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                        &pw_attr,
                                        input_password,
                                        INPUT_PASSWORD_LEN,
                                        &pw_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

            /* Start the H2E derivation for WPA3-SAE GDH protocol */
            status = psa_key_derivation_setup(&h2e_kdf, PSA_ALG_WPA3_SAE_H2E(PSA_ALG_SHA_256));
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

            /* Use SSID as salt for derivation */
            status = psa_key_derivation_input_bytes(&h2e_kdf, PSA_KEY_DERIVATION_INPUT_SALT,
                                                    ssid, SSID_LEN);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

            /* Provide the imported password key as derivation input */
            status = psa_key_derivation_input_key(&h2e_kdf, PSA_KEY_DERIVATION_INPUT_PASSWORD,
                                                  pw_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

            /* Generate the derived key that will be used by psa_pake_setup */
            status = psa_key_derivation_output_key(&attributes, &h2e_kdf, &key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

            /* Destroy the intermediate key */
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, pw_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

            /* Reset the intermediate key attributes */
            val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &pw_attr);

            /* Abort the derivation operation after outputting the key */
            psa_key_derivation_abort(&h2e_kdf);
        }
        /* For other cases, import the test key data directly into the key slot */
        else
        {
            status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                        &attributes,
                                        check1[i].data,
                                        check1[i].data_length,
                                        &key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));
        }

        /* Setup PAKE operation object */
        status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP,
                                      &operation,
                                      key,
                                      &cipher_suite);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(10));

        /* Whether setup succeeded or failed, abort must succeed.
           Abort a PAKE operation */
        status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT,
                                      &operation);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(11));

        /* If setup failed, reproduce the failure, so that the caller can
           test the resulting state of the operation object */
        if (check1[i].expected_status != PSA_SUCCESS)
        {
            status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP,
                                          &operation, key,
                                          &cipher_suite);
            TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(12));
        }

        /* Destroy the key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY,
                                      key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(13));

        /* Reset the key attributes */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES,
                             &attributes);

        if (valid_test_input_index < 0)
            valid_test_input_index = i;
}

    return VAL_STATUS_SUCCESS;
}

int32_t psa_pake_setup_negative_test(caller_security_t caller __UNUSED)
{
    int32_t                 status;
    psa_pake_cipher_suite_t cipher_suite = PSA_PAKE_CIPHER_SUITE_INIT;
    psa_pake_operation_t    operation = PSA_PAKE_OPERATION_INIT;

    if (valid_test_input_index < 0)
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);

      /* Initialize the PSA crypto library*/
        status = val->crypto_function(VAL_CRYPTO_INIT);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

      /* Setting up the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Setup cipher_suite object parameters */
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_ALGORITHM,
                             &cipher_suite,
                             check1[valid_test_input_index].alg);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_PRIMITIVE,
                             &cipher_suite,
                            check1[valid_test_input_index].pake_primitive);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_KEY_CONFIRMATION,
                             &cipher_suite,
                             check1[valid_test_input_index].key_confirmation);

   val->print(TEST, "Check %d: Test psa_pake_setup - zero as key handle\n", g_test_count++);

       /* Setup PAKE opeartion object with invalid key */
        status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP,
                                      &operation,
                                      0,
                                      &cipher_suite);
        TEST_ASSERT_EQUAL(status, PSA_ERROR_INVALID_HANDLE, TEST_CHECKPOINT_NUM(3));

            return VAL_STATUS_SUCCESS;
}
