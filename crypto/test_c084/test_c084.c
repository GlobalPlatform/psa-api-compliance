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
#include "test_c084.h"
#include "test_data.h"

const client_test_t test_c084_crypto_list[] = {
    NULL,
    psa_attach_key_test,
    NULL,
};

int32_t psa_attach_key_test(caller_security_t caller __UNUSED)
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
        psa_key_id_t key = (psa_key_id_t)1;

        val->print(TEST, "Check %d: ", i + 1);
        val->print(TEST, check1[i].test_desc, 0);

        /* Reprogram the watchdog timer for each check */
        status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
        TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

        /* Set the lifetime, implementation key location and usage policy */
        val->crypto_function(VAL_CRYPTO_SET_KEY_LIFETIME, &attributes, check1[i].lifetime);
        val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS, &attributes, check1[i].usage_flags);

        /* Attempt to attach implementation-provided key material using the label */
        status = val->crypto_function(VAL_CRYPTO_ATTACH_KEY, &attributes, check1[i].label,
                                      check1[i].label_length, &key);
        TEST_ASSERT_DUAL(status, check1[i].expected_status[0], check1[i].expected_status[1],
                         TEST_CHECKPOINT_NUM(3));

        if (status != PSA_SUCCESS)
        {
            /* The API must set the output key identifier to null on failure */
            TEST_ASSERT_EQUAL(key, PSA_KEY_ID_NULL, TEST_CHECKPOINT_NUM(4));
        }

        /* Reset the attribute object after use */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES, &attributes);
    }
    return VAL_STATUS_SUCCESS;
}
