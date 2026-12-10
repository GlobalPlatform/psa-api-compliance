/** @file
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
#include "test_c081.h"
#include "test_data.h"

const client_test_t test_c081_crypto_list[] = {
    NULL,
    psa_pake_wpa3_sae_test,
    NULL,
};

extern uint32_t g_test_count;

static int32_t derive_password_token(psa_key_id_t password_key, psa_algorithm_t pake_alg,
                                     psa_algorithm_t h2e_alg, psa_key_type_t token_type,
                                     size_t token_bits, psa_key_id_t *token_key)
{
    psa_status_t status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_derivation_operation_t kdf = PSA_KEY_DERIVATION_OPERATION_INIT;

    /* Setup H2E key derivation */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_SETUP, &kdf, h2e_alg);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

    /* Provide SSID as salt */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, &kdf,
                                  PSA_KEY_DERIVATION_INPUT_SALT, ssid, SSID_LEN);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

    /* Provide password key */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_KEY, &kdf,
                                  PSA_KEY_DERIVATION_INPUT_PASSWORD, password_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

    /* Setup the attributes for the password token */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes, token_type);
    val->crypto_function(VAL_CRYPTO_SET_KEY_BITS, &attributes, token_bits);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes, PSA_KEY_USAGE_DERIVE);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes, pake_alg);

    /* Generate password token */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_OUTPUT_KEY,
                                  &attributes, &kdf, token_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

    /* Abort key derivation operation */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_ABORT, &kdf);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));
    val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &attributes);

    return VAL_STATUS_SUCCESS;
}

static int32_t setup_sae_operation(psa_pake_operation_t *operation, psa_key_id_t key,
                                   const psa_pake_cipher_suite_t *cipher_suite,
                                   const uint8_t *user, size_t user_length,
                                   const uint8_t *peer, size_t peer_length)
{
    psa_status_t status;

    /* Setup PAKE operation object */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP, operation, key, cipher_suite);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(10));

    /* Set user ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_USER, operation, user, user_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(11));

    /* Set peer ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_PEER, operation, peer, peer_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));

    return VAL_STATUS_SUCCESS;
}

static int32_t send_message(psa_pake_operation_t *from, psa_pake_operation_t *to,
                            psa_pake_step_t step, size_t output_size,
                            int checkpoint)
{
    psa_status_t status;
    uint8_t data[PSA_PAKE_OUTPUT_MAX_SIZE];
    size_t data_length = 0;

    /* Keep the requested PAKE message size within the local buffer */
    if (output_size > sizeof(data))
    {
        val->print(ERROR, "PAKE output size exceeds the message buffer\n", 0);
        return VAL_STATUS_INVALID;
    }

    /* Get output from sender */
    status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, from, step, data,
                                  sizeof(data), &data_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint));
    TEST_ASSERT_EQUAL(data_length, output_size, TEST_CHECKPOINT_NUM(checkpoint + 1));

    /* Provide output to receiver */
    status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, to, step, data, data_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 2));

    return VAL_STATUS_SUCCESS;
}

static int32_t extract_and_derive(psa_pake_operation_t *operation, psa_algorithm_t kdf_alg,
                                  size_t expected_pmk_size, size_t derived_size,
                                  uint8_t *exported_pmk, uint8_t *derived_key_material,
                                  int checkpoint)
{
    psa_status_t status;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_derivation_operation_t kdf = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_id_t shared_key = 0;
    size_t exported_length = 0;

   /* A PAKE shared secret may be returned as PSA_KEY_TYPE_DERIVE. Grant EXPORT deliberately so
    * this test can compare the two stations' PMKs, in addition to using each PMK as a KDF input */
    val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &attributes, PSA_KEY_TYPE_DERIVE);
    val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes,
                         PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &attributes, kdf_alg);

    /* Extract shared secret as a key derivation key */
    status = val->crypto_function(VAL_CRYPTO_PAKE_GET_SHARED_KEY,
                                  operation, &attributes, &shared_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint));

    /* Export shared secret */
    status = val->crypto_function(VAL_CRYPTO_EXPORT_KEY, shared_key, exported_pmk,
                                  PSA_HASH_MAX_SIZE, &exported_length);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 1));
    TEST_ASSERT_EQUAL(exported_length, expected_pmk_size, TEST_CHECKPOINT_NUM(checkpoint + 2));

    /* Setup key derivation operation */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_SETUP, &kdf, kdf_alg);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 3));

    /* Provide shared key as secret */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_KEY, &kdf,
                                  PSA_KEY_DERIVATION_INPUT_SECRET, shared_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 4));

    /* Provide key derivation info */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_INPUT_BYTES, &kdf,
                                  PSA_KEY_DERIVATION_INPUT_INFO,
                                  input_bytes_data, INPUT_BYTES_DATA_LEN);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 5));

    /* Derive additional key material */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_OUTPUT_BYTES, &kdf,
                                  derived_key_material, derived_size);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 6));

    /* Abort key derivation operation */
    status = val->crypto_function(VAL_CRYPTO_KEY_DERIVATION_ABORT, &kdf);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 7));

    /* Destroy shared key */
    status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, shared_key);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(checkpoint + 8));
    val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &attributes);

    return VAL_STATUS_SUCCESS;
}

int32_t psa_pake_wpa3_sae_test(caller_security_t caller __UNUSED)
{
#if defined(ARCH_TEST_WPA3_SAE)
    int32_t num_checks = sizeof(check1) / sizeof(check1[0]);
    size_t i;
    psa_status_t status;
    psa_key_attributes_t password_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_pake_cipher_suite_t cipher_suite = PSA_PAKE_CIPHER_SUITE_INIT;

    if (num_checks == 0)
    {
        val->print(TEST, "No test available for the selected crypto configuration\n", 0);
        return RESULT_SKIP(VAL_STATUS_NO_TESTS);
    }

    /* Initialize PSA crypto library */
    status = val->crypto_function(VAL_CRYPTO_INIT);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

    for (i = 0; i < (size_t)num_checks; i++)
    {
        psa_pake_operation_t station_a = PSA_PAKE_OPERATION_INIT;
        psa_pake_operation_t station_b = PSA_PAKE_OPERATION_INIT;
        psa_key_id_t password_key = 0;
        psa_key_id_t pake_key = 0;
        uint8_t pmk_a[PSA_HASH_MAX_SIZE] = {0};
        uint8_t pmk_b[PSA_HASH_MAX_SIZE] = {0};
        uint8_t derived_key_a[PSA_HASH_MAX_SIZE] = {0};
        uint8_t derived_key_b[PSA_HASH_MAX_SIZE] = {0};
        uint8_t pmkid_a[WPA3_SAE_PMKID_SIZE];
        uint8_t pmkid_b[WPA3_SAE_PMKID_SIZE];
        size_t pmkid_a_length = 0, pmkid_b_length = 0;
        size_t output_size;
        static const uint8_t confirm_count[] = {0x01u, 0x00u};

        val->print(TEST, "Check %d: ", g_test_count++);
        val->print(TEST, check1[i].test_desc, 0);

        if ((check1[i].expected_pmk_size > PSA_HASH_MAX_SIZE) ||
            (check1[i].derived_size > PSA_HASH_MAX_SIZE))
        {
            val->print(ERROR, "Expected PAKE output exceeds the local buffers\n", 0);
            return RESULT_FAIL(VAL_STATUS_INVALID);
        }

        /* Setting up the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Setup the attributes for the password key */
        val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE, &password_attributes,
                             PSA_KEY_TYPE_PASSWORD);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &password_attributes,
                             PSA_KEY_USAGE_DERIVE);
        val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM, &password_attributes,
                             PSA_ALG_WPA3_SAE_ANY);

        /* Import the password into the key slot */
        status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY, &password_attributes,
                                      input_password, INPUT_PASSWORD_LEN, &password_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

        /* Use password key for looping method */
        pake_key = password_key;
        if (check1[i].use_password_token)
        {
            /* Generate password token for H2E method */
            status = derive_password_token(password_key, check1[i].alg, check1[i].h2e_alg,
                                           check1[i].token_type, check1[i].token_bits,
                                           &pake_key);
            TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(9));
        }

        /* Setup cipher suite object parameters */
        cipher_suite = (psa_pake_cipher_suite_t)PSA_PAKE_CIPHER_SUITE_INIT;
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_ALGORITHM,
                             &cipher_suite, check1[i].alg);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_PRIMITIVE,
                             &cipher_suite, check1[i].pake_primitive);
        val->crypto_function(VAL_CRYPTO_PAKE_CS_SET_KEY_CONFIRMATION,
                             &cipher_suite, PSA_PAKE_CONFIRMED_KEY);

        /* Setup WPA3-SAE operation for station A */
        status = setup_sae_operation(&station_a, pake_key, &cipher_suite,
                                     user_mac, USER_MAC_LEN, peer_mac, PEER_MAC_LEN);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(12));
        /* Setup WPA3-SAE operation for station B */
        status = setup_sae_operation(&station_b, pake_key, &cipher_suite,
                                     peer_mac, PEER_MAC_LEN, user_mac, USER_MAC_LEN);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(12));

        /* Exchange commit values */
        output_size = PSA_PAKE_OUTPUT_SIZE(check1[i].alg, check1[i].pake_primitive,
                                           PSA_PAKE_STEP_COMMIT);
        status = send_message(&station_a, &station_b, PSA_PAKE_STEP_COMMIT,
                              output_size, 13);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(14));
        status = send_message(&station_b, &station_a, PSA_PAKE_STEP_COMMIT,
                              output_size, 15);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(16));

        /* Provide rejected groups */
        status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &station_a,
                                      PSA_PAKE_STEP_SALT, check1[i].rejected_groups,
                                      check1[i].rejected_groups_size);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(17));
        status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &station_b,
                                      PSA_PAKE_STEP_SALT, check1[i].rejected_groups,
                                      check1[i].rejected_groups_size);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(18));

        /* Set confirmation counter */
        status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &station_a,
                                      PSA_PAKE_STEP_CONFIRM_COUNT, confirm_count,
                                      sizeof(confirm_count));
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(19));
        status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &station_b,
                                      PSA_PAKE_STEP_CONFIRM_COUNT, confirm_count,
                                      sizeof(confirm_count));
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(20));

        /* Exchange confirm values */
        output_size = PSA_PAKE_OUTPUT_SIZE(check1[i].alg, check1[i].pake_primitive,
                                           PSA_PAKE_STEP_CONFIRM);
        status = send_message(&station_a, &station_b, PSA_PAKE_STEP_CONFIRM,
                              output_size, 21);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(22));
        status = send_message(&station_b, &station_a, PSA_PAKE_STEP_CONFIRM,
                              output_size, 23);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(24));

        /* Get PMKID from both stations */
        status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &station_a,
                                      PSA_PAKE_STEP_KEY_ID, pmkid_a, sizeof(pmkid_a),
                                      &pmkid_a_length);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(25));
        status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &station_b,
                                      PSA_PAKE_STEP_KEY_ID, pmkid_b, sizeof(pmkid_b),
                                      &pmkid_b_length);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(26));
        /* Compare PMKID from both stations */
        TEST_ASSERT_EQUAL(pmkid_a_length, WPA3_SAE_PMKID_SIZE, TEST_CHECKPOINT_NUM(27));
        TEST_ASSERT_EQUAL(pmkid_b_length, WPA3_SAE_PMKID_SIZE, TEST_CHECKPOINT_NUM(28));
        TEST_ASSERT_MEMCMP(pmkid_a, pmkid_b, WPA3_SAE_PMKID_SIZE, TEST_CHECKPOINT_NUM(29));

        /* Extract PMK and derive additional key material from station A */
        status = extract_and_derive(&station_a, check1[i].kdf_alg,
                                    check1[i].expected_pmk_size, check1[i].derived_size,
                                    pmk_a, derived_key_a, 30);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(38));
        /* Extract PMK and derive additional key material from station B */
        status = extract_and_derive(&station_b, check1[i].kdf_alg,
                                    check1[i].expected_pmk_size, check1[i].derived_size,
                                    pmk_b, derived_key_b, 39);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(47));

        /* Compare PMK and derived key material */
        TEST_ASSERT_MEMCMP(pmk_a, pmk_b, check1[i].expected_pmk_size,
                           TEST_CHECKPOINT_NUM(48));
        TEST_ASSERT_MEMCMP(derived_key_a, derived_key_b, check1[i].derived_size,
                           TEST_CHECKPOINT_NUM(49));

        /* Abort PAKE operations */
        status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT, &station_a);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(50));
        status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT, &station_b);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(51));

        /* Destroy password token */
        if (check1[i].use_password_token) {
            status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, pake_key);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(52));
        }
        /* Destroy password key */
        status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, password_key);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(53));
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &password_attributes);
    }

    return VAL_STATUS_SUCCESS;
#else
    val->print(TEST, "No test available for the selected crypto configuration\n", 0);
    return RESULT_SKIP(VAL_STATUS_NO_TESTS);
#endif
}
