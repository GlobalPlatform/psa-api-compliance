/** @file
 * Copyright (c) 2018-2026, Arm Limited or its affiliates. All rights reserved.
 * Copyright 2026 GlobalPlatform, Inc. and contributors
 * SPDX-License-Identifier : Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
**/

#include "val_interfaces.h"
#include "test_c004.h"

#define TEST_NUM  VAL_CREATE_TEST_ID(VAL_CRYPTO_BASE, 4)
#define TEST_DESC "psa_export_public_key : Desc=Key Management APIs : "

TEST_PUBLISH(TEST_NUM, test_entry);
val_api_t *val = NULL;

void test_entry(val_api_t *val_api)
{
    int32_t   status = VAL_STATUS_SUCCESS;

    val = val_api;

    /* test init */
    val->test_init(TEST_NUM, VAL_CRYPTO_BASE, TEST_DESC,
                             TEST_FIELD(TEST_ISOLATION_L1, WD_HIGH_TIMEOUT));
    if (!IS_TEST_START(val->get_status()))
    {
        goto test_exit;
    }

    /* Execute list of tests available in test[num]_crypto_list from Non-secure side*/
    status = val->execute_non_secure_tests(test_c004_crypto_list);

    if (VAL_IS_ERROR(status))
    {
        goto test_exit;
    }

test_exit:
    crypto_common_exit_action();
    val->crypto_function(VAL_CRYPTO_FREE);
    val->test_exit();
}
