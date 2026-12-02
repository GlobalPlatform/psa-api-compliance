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
#include "test_c090.h"
#include "test_data.h"

const client_test_t test_c090_crypto_list[] = {
    NULL,
    psa_xof_output_test,
    NULL,
};

int32_t psa_xof_output_test(caller_security_t caller __UNUSED)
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
        psa_xof_operation_t operation = PSA_XOF_OPERATION_INIT;
        uint8_t output[XOF_OUTPUT_LENGTH];

        val->print(TEST, "Check %d: ", i + 1);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Start a multi-part XOF operation */
        status = val->crypto_function(VAL_CRYPTO_XOF_SETUP, &operation, check1[i].alg);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

        /* Set the context for an XOF algorithm that supports it */
        if (PSA_ALG_XOF_HAS_CONTEXT(check1[i].alg))
        {
            status = val->crypto_function(VAL_CRYPTO_XOF_SET_CONTEXT, &operation,
                                          check1[i].context, check1[i].context_length);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));
        }

        if ((check1[i].input != NULL) &&
            (check1[i].input_length >= FIRST_INPUT_LENGTH + SECOND_INPUT_LENGTH))
        {
            size_t third_input_length = check1[i].input_length - FIRST_INPUT_LENGTH -
                                        SECOND_INPUT_LENGTH;

            /* Provide the input in multiple fragments */
            status = val->crypto_function(VAL_CRYPTO_XOF_UPDATE, &operation, check1[i].input,
                                          FIRST_INPUT_LENGTH);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

            status = val->crypto_function(VAL_CRYPTO_XOF_UPDATE, &operation,
                                          check1[i].input + FIRST_INPUT_LENGTH,
                                          SECOND_INPUT_LENGTH);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

            status = val->crypto_function(VAL_CRYPTO_XOF_UPDATE, &operation,
                                          check1[i].input + FIRST_INPUT_LENGTH +
                                          SECOND_INPUT_LENGTH, third_input_length);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));
        }
        else if (check1[i].input != NULL)
        {
            /* Provide the input in a single fragment */
            status = val->crypto_function(VAL_CRYPTO_XOF_UPDATE, &operation, check1[i].input,
                                          check1[i].input_length);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));
        }

        /* Extract the requested number of bytes from the XOF output stream */
        status = val->crypto_function(VAL_CRYPTO_XOF_OUTPUT, &operation, output,
                                      check1[i].output_length);
        TEST_ASSERT_EQUAL(status, check1[i].expected_status, TEST_CHECKPOINT_NUM(8));

        /* Compare the generated output with the expected output */
        TEST_ASSERT_MEMCMP(output, check1[i].expected_output, check1[i].output_length,
                           TEST_CHECKPOINT_NUM(9));

        /* Abort the XOF operation */
        status = val->crypto_function(VAL_CRYPTO_XOF_ABORT, &operation);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(10));

        /* Check output after abort */
        status = val->crypto_function(VAL_CRYPTO_XOF_OUTPUT, &operation, output,
                                      check1[i].output_length);
        TEST_ASSERT_EQUAL(status, PSA_ERROR_BAD_STATE, TEST_CHECKPOINT_NUM(11));

        /* Reset the operation after error */
        status = val->crypto_function(VAL_CRYPTO_XOF_ABORT, &operation);
        TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));
    }

    return VAL_STATUS_SUCCESS;
}
