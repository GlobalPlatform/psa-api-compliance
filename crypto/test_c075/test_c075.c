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
#include "test_c075.h"
#include "test_data.h"

const client_test_t test_c075_crypto_list[] = {
    NULL,
    psa_pake_input_test,
    NULL,
};

extern  uint32_t g_test_count;

int32_t pake_output_buffer_size(psa_pake_step_t step, psa_algorithm_t alg,
                                psa_pake_primitive_t primitive)
{

 size_t output_size;

 switch (step)
            {
              case PSA_PAKE_STEP_KEY_SHARE:
              case PSA_PAKE_STEP_ZK_PUBLIC:
              case PSA_PAKE_STEP_ZK_PROOF:
              case PSA_PAKE_STEP_CONFIRM:
                    output_size = PSA_PAKE_OUTPUT_SIZE(alg, primitive, step);
                    break;

              default:
                   output_size = PSA_PAKE_OUTPUT_MAX_SIZE;
                   break;
            }

  return output_size;
}

int32_t jpake_setup_fun(psa_pake_operation_t *op, const uint8_t *user, const uint8_t *peer,
                        psa_key_id_t pw_key, psa_pake_role_t role,
                        psa_pake_cipher_suite_t *cipher_suite)
{
   val->print(DBG, "Starting with JPAKE setup..\n", 0);

   psa_status_t status;

  /* Initialize PSA crypto library */
  status = val->crypto_function(VAL_CRYPTO_INIT);
  TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

  /* Setting up the watchdog timer for each check */
  status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
  TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

   /* Setup PAKE operation object */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP,
                                   op,
                                   pw_key,
                                   cipher_suite);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

   /* Set role for PAKE Operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_ROLE,
                                  op,
                                  role);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

   /* Set user ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_USER,
                                  op,
                                  user,
                                  sizeof(user));
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

   /* Set peer ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_PEER,
                                  op,
                                  peer,
                                  sizeof(peer));
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

   return VAL_STATUS_SUCCESS;
}

int32_t spake2p_setup_fun(psa_pake_operation_t *op, const uint8_t *user, const uint8_t *peer,
                          const uint8_t *context, psa_key_id_t key, psa_pake_role_t role,
                          psa_pake_cipher_suite_t *cipher_suite)
{
  val->print(DBG, "Starting with spake2p setup...\n", 0);

  psa_status_t status;

  /* Initialize PSA crypto library */
  status = val->crypto_function(VAL_CRYPTO_INIT);
  TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(1));

  /* Setting up the watchdog timer for each check */
  status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
  TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

   /* Setup PAKE operation object */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP,
                                   op,
                                   key,
                                   cipher_suite);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

   /* Set role for PAKE Operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_ROLE,
                                  op,
                                  role);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

   /* Set user ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_USER,
                                  op,
                                  user,
                                  sizeof(user));
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

   /* Set peer ID for PAKE operation */
    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_PEER,
                                  op,
                                  peer,
                                  sizeof(peer));
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

   /* Set context for the PAKE operation */
     status = val->crypto_function(VAL_CRYPTO_PAKE_SET_CONTEXT,
                                   op,
                                   context,
                                   sizeof(context));
     TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));

   return VAL_STATUS_SUCCESS;
}

int32_t wpa3_sae_setup_fun(psa_pake_operation_t *op, const uint8_t *user, size_t user_len,
                           const uint8_t *peer, size_t peer_len, psa_key_id_t key,
                           psa_pake_cipher_suite_t *cipher_suite)
{
    psa_status_t status;

    status = val->crypto_function(VAL_CRYPTO_PAKE_SETUP, op, key, cipher_suite);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_USER, op, user, user_len);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(5));

    status = val->crypto_function(VAL_CRYPTO_PAKE_SET_PEER, op, peer, peer_len);
    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

    return VAL_STATUS_SUCCESS;
}

int32_t psa_pake_input_test(caller_security_t caller __UNUSED)
{
    int                     num_checks = sizeof(check1)/sizeof(check1[0]);
    int32_t                 i, status;
    uint8_t                 output[PSA_PAKE_OUTPUT_MAX_SIZE];
    size_t                  output_length, output_size;
    psa_key_attributes_t    attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_pake_cipher_suite_t cipher_suite = PSA_PAKE_CIPHER_SUITE_INIT;
    psa_pake_operation_t    user = PSA_PAKE_OPERATION_INIT;
    psa_pake_operation_t    peer = PSA_PAKE_OPERATION_INIT;
    psa_pake_operation_t    client = PSA_PAKE_OPERATION_INIT;
    psa_pake_operation_t    server = PSA_PAKE_OPERATION_INIT;
    psa_key_id_t            pw_key, ckey, skey;
    psa_pake_step_t         step;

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
                           &user);
      val->crypto_function(VAL_CRYPTO_PAKE_OPERATION_INIT,
                           &peer);
      val->crypto_function(VAL_CRYPTO_PAKE_OPERATION_INIT,
                           &client);
      val->crypto_function(VAL_CRYPTO_PAKE_OPERATION_INIT,
                           &server);

     /* Setting up the watchdog timer for each check */
      status = val->wd_reprogram_timer(WD_CRYPTO_TIMEOUT);
      TEST_ASSERT_EQUAL(status, VAL_STATUS_SUCCESS, TEST_CHECKPOINT_NUM(2));

      /* Setup the attributes for the key */
      if (PSA_ALG_IS_JPAKE(check1[i].alg) || PSA_ALG_IS_WPA3_SAE(check1[i].alg))
       {
         val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE,
                                &attributes,
                                check1[i].type);
         val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS,
                                &attributes,
                                check1[i].usage_flag);
         val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM,
                                &attributes,
                                check1[i].alg);
       } else {
         val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE,
                                &attributes,
                                check1[i].ctype);
         val->crypto_function(VAL_CRYPTO_SET_KEY_USAGE_FLAGS,
                                &attributes,
                                check1[i].usage_flag);
         val->crypto_function(VAL_CRYPTO_SET_KEY_ALGORITHM,
                                &attributes,
                                check1[i].alg);
       }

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

      /* Import the key data into the key slot */
      if (PSA_ALG_IS_JPAKE(check1[i].alg))
       {
         status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                      &attributes,
                                      check1[i].data1,
                                      check1[i].data1_length,
                                      &pw_key);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

         status = jpake_setup_fun(&user, check1[i].user_id, check1[i].peer_id, pw_key,
                                  check1[i].user_role, &cipher_suite);

         status = jpake_setup_fun(&peer, check1[i].peer_id, check1[i].user_id, pw_key,
                                  check1[i].user_role, &cipher_suite);
       }
       else if (PSA_ALG_IS_WPA3_SAE(check1[i].alg))
       {
           status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                         &attributes,
                                         check1[i].data1,
                                         check1[i].data1_length,
                                         &pw_key);
           TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

           status = wpa3_sae_setup_fun(&client, check1[i].user_id, check1[i].user_id_len,
                                       check1[i].peer_id, check1[i].peer_id_len, pw_key,
                                       &cipher_suite);

           status = wpa3_sae_setup_fun(&server, check1[i].peer_id, check1[i].peer_id_len,
                                       check1[i].user_id, check1[i].user_id_len, pw_key,
                                       &cipher_suite);
         }
       else
          {
            status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                          &attributes,
                                          check1[i].data1,
                                          check1[i].data1_length,
                                          &ckey);
            TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(3));

            val->crypto_function(VAL_CRYPTO_SET_KEY_TYPE,
                                 &attributes,
                                 check1[i].stype);

            status = val->crypto_function(VAL_CRYPTO_IMPORT_KEY,
                                          &attributes,
                                          check1[i].data2,
                                          check1[i].data2_length,
                                          &skey);
           TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(4));

           status = spake2p_setup_fun(&client, check1[i].user_id, check1[i].peer_id,
                                      check1[i].context, ckey, check1[i].user_role, &cipher_suite);

           status = spake2p_setup_fun(&server, check1[i].peer_id, check1[i].user_id,
                                      check1[i].context, skey, check1[i].peer_role, &cipher_suite);
        }

     if (PSA_ALG_IS_WPA3_SAE(check1[i].alg))
       {
         static const uint8_t confirm_count[2] = {1, 0};
         /* Rejected WPA3-SAE groups encoded as little-endian group identifiers. */
         static const uint8_t rejected_groups[4] = {20, 0, 21, 0};

         /* Exchange commit values in both directions. */
         status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &client,
                                       PSA_PAKE_STEP_COMMIT, output, sizeof(output),
                                       &output_length);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(7));
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &server,
                                       PSA_PAKE_STEP_COMMIT, output, output_length);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(8));

         status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &server,
                                       PSA_PAKE_STEP_COMMIT, output, sizeof(output),
                                       &output_length);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(9));
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &client,
                                       PSA_PAKE_STEP_COMMIT, output, output_length);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(10));

         /* Provide the rejected-group list used during key derivation. */
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &client,
                                       PSA_PAKE_STEP_SALT, rejected_groups,
                                       sizeof(rejected_groups));
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(11));
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &server,
                                       PSA_PAKE_STEP_SALT, rejected_groups,
                                       sizeof(rejected_groups));
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));

         /* Set the send-confirm counter before generating confirmations. */
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &client,
                                       PSA_PAKE_STEP_CONFIRM_COUNT,
                                       confirm_count, sizeof(confirm_count));
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(13));
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &server,
                                       PSA_PAKE_STEP_CONFIRM_COUNT,
                                       confirm_count, sizeof(confirm_count));
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(14));

         /* Generate and verify confirmation values in both directions. */
         status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &client,
                                       PSA_PAKE_STEP_CONFIRM, output, sizeof(output),
                                       &output_length);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(15));

         if (check1[i].expected_status[1] == PSA_ERROR_INVALID_SIGNATURE)
         {
             /* Corrupt a valid confirmation to test verification failure. */
             TEST_ASSERT_RANGE(output_length, 1, sizeof(output), TEST_CHECKPOINT_NUM(16));
             output[output_length - 1] ^= 1u;
             status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &server,
                                           PSA_PAKE_STEP_CONFIRM, output, output_length);
             TEST_ASSERT_EQUAL(status, check1[i].expected_status[1],
                               TEST_CHECKPOINT_NUM(17));

             step = PSA_PAKE_STEP_CONFIRM;
        }
         else
         {
             status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &server,
                                           PSA_PAKE_STEP_CONFIRM, output, output_length);
             TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(18));
             status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT, &server,
                                           PSA_PAKE_STEP_CONFIRM, output,
                                           sizeof(output), &output_length);
             TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(19));
             status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &client,
                                           PSA_PAKE_STEP_CONFIRM, output, output_length);
             TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(20));

             /* KEY_ID is output-only. Test its rejection last because the error
              * transitions the operation to an error state. */
             status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT, &client,
                                           PSA_PAKE_STEP_KEY_ID, output, 16);
             TEST_ASSERT_DUAL(status, PSA_ERROR_INVALID_ARGUMENT,
                              PSA_ERROR_NOT_SUPPORTED, TEST_CHECKPOINT_NUM(21));

             step = PSA_PAKE_STEP_KEY_ID;
         }
       }
     else
       for (step = 1; step < 5; step++)
      {
         output_size = pake_output_buffer_size(step, check1[i].alg,
                                                    check1[i].pake_primitive);
        if (PSA_ALG_IS_JPAKE(check1[i].alg))
        {
             if (step < 4) {
               /* Get output for the step of Password Authenticated key exchange */
                status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT,
                                              &user,
                                              step,
                                              output,
                                              output_size,
                                              &output_length);
                TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(6));

		            if (step == 3 &&
                        check1[i].expected_status[1] == PSA_ERROR_INVALID_SIGNATURE)
                {
                  /* Corrupt the generated proof to test verification failure. */
                  TEST_ASSERT_RANGE(output_length, 1, sizeof(output), TEST_CHECKPOINT_NUM(7));
                  output[output_length - 1] ^= 1u;
                  status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                &peer,
                                                step,
                                                output, output_length);
                  TEST_ASSERT_EQUAL(status, check1[i].expected_status[1], TEST_CHECKPOINT_NUM(8));

                  val->print(DBG, "JPAKE invalid signature check pass\n", 0);
                  break;
                }
                else
                {
                  /* Provide input for the step of Password Authenticated Key exchange */
                  status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                &peer,
                                                step,
                                                output,
                                                output_length);
                  TEST_ASSERT_EQUAL(status, check1[i].expected_status[0], TEST_CHECKPOINT_NUM(9));
                }

               /* Expect a invalid argument error for invalid input provided for the input step */
                status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                              &peer,
                                              step,
                                              NULL,
                                              output_length);
                TEST_ASSERT_DUAL(status, PSA_ERROR_INVALID_ARGUMENT,
                                         PSA_ERROR_NOT_SUPPORTED, TEST_CHECKPOINT_NUM(10));
            } else
                 {
                   /* Expect an error if invalid step (PSA_PAKE_STEP_CONFIRM) provided as input */
                     status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                   &peer,
                                                   step,
                                                   output,
                                                   output_length);
                    TEST_ASSERT_DUAL(status, PSA_ERROR_INVALID_ARGUMENT,
                                             PSA_ERROR_NOT_SUPPORTED, TEST_CHECKPOINT_NUM(11));
              }
         } else if (PSA_ALG_IS_SPAKE2P(check1[i].alg))
             {
              if (step == 1)
               {
               /* Get output for the step of password authenticated key exchange */
                  status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT,
                                                &client,
                                                step,
                                                output,
                                                output_size,
                                                &output_length);
                  TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(12));

                /* Provide input for the step of Password Authenticated Key exchange */
                   status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                 &server,
                                                 step,
                                                 output,
                                                 output_length);
                   TEST_ASSERT_DUAL(status, check1[i].expected_status[0],
                                            check1[i].expected_status[1], TEST_CHECKPOINT_NUM(13));

                 /* Get output for the step of password authenticated key exchange */
                    status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT,
                                                  &server,
                                                  step,
                                                  output,
                                                  output_size,
                                                  &output_length);
                    TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(14));

                /* Provide input for the step of Password Authenticated Key exchange */
                   status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                 &client,
                                                 step,
                                                 output,
                                                 output_length);
                   TEST_ASSERT_DUAL(status, check1[i].expected_status[0],
                                            check1[i].expected_status[1], TEST_CHECKPOINT_NUM(15));
               } else if (step == 4) {
                 /* Get output for the step of password authenticated key exchange */
                 status = val->crypto_function(VAL_CRYPTO_PAKE_OUTPUT,
                                               &server,
                                               step,
                                               output,
                                               output_size,
                                               &output_length);
                 TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(16));

	                if (check1[i].expected_status[1] == PSA_ERROR_INVALID_SIGNATURE)
                  {
                    /* Corrupt the generated confirmation to test verification failure. */
                    TEST_ASSERT_RANGE(output_length, 1, sizeof(output), TEST_CHECKPOINT_NUM(17));
                    output[output_length - 1] ^= 1u;
                    status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                  &client,
                                                  step,
                                                  output, output_length);
                    TEST_ASSERT_EQUAL(status, check1[i].expected_status[1],
                                                          TEST_CHECKPOINT_NUM(18));

                    val->print(DBG, "spake2p Invalid signature check \n", 0);
                    break;
                  }

                 /* Provide input for the step of Password Authenticated Key exchange */
                   status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                 &client,
                                                 step,
                                                 output,
                                                 output_length);
                   TEST_ASSERT_EQUAL(status, check1[i].expected_status[0], TEST_CHECKPOINT_NUM(19));
                 }
                 else
                 {
            /* Expect an error if invalid step (PSA_PAKE_STEP_ZK_PUBLIC / PSA_PAKE_STEP_ZK_PROOF)
                                        is provided as an input */
                    status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                                   &server,
                                                   step,
                                                   output,
                                                   output_length);
                     TEST_ASSERT_DUAL(status, PSA_ERROR_INVALID_ARGUMENT,
                                              PSA_ERROR_NOT_SUPPORTED, TEST_CHECKPOINT_NUM(20));
                  }
            }
      }

	       if (PSA_ALG_IS_JPAKE(check1[i].alg) || PSA_ALG_IS_WPA3_SAE(check1[i].alg))
         {
           /* Abort the PAKE operation object */
	         status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT,
                         PSA_ALG_IS_WPA3_SAE(check1[i].alg) ? &client : &user);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(21));

	         status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT,
                         PSA_ALG_IS_WPA3_SAE(check1[i].alg) ? &server : &peer);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(22));

     /* Expect a bad state when psa_pake_input is called on a inactive PAKE operation object */
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                         PSA_ALG_IS_WPA3_SAE(check1[i].alg) ? &client : &peer,
                                       step,
                                       output,
                                       output_length);
         TEST_ASSERT_EQUAL(status, PSA_ERROR_BAD_STATE, TEST_CHECKPOINT_NUM(23));

          /* Destroy the key */
         status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, pw_key);
         TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(24));

        /* Reset the key attributes */
        val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES,
                             &attributes);

       }
       else
       {
          status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT, &client);
          TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(25));

          status = val->crypto_function(VAL_CRYPTO_PAKE_ABORT, &server);
          TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(26));

        /* Expect a bad state when psa_pake_input is called on a inactive PAKE operation object */
         status = val->crypto_function(VAL_CRYPTO_PAKE_INPUT,
                                       &client,
                                       step,
                                       output,
                                       output_length);
         TEST_ASSERT_EQUAL(status, PSA_ERROR_BAD_STATE, TEST_CHECKPOINT_NUM(27));

          /* Destroy the key */
          status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, ckey);
          TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(28));

          status = val->crypto_function(VAL_CRYPTO_DESTROY_KEY, skey);
          TEST_ASSERT_EQUAL(status, PSA_SUCCESS, TEST_CHECKPOINT_NUM(29));

         /* Reset the key attributes */
          val->crypto_function(VAL_CRYPTO_RESET_KEY_ATTRIBUTES,
                               &attributes);
     }
 }
    return VAL_STATUS_SUCCESS;
}
