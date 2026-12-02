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

#include "test_crypto_common.h"

typedef struct {
    char                    test_desc[75];
    psa_algorithm_t         alg;
    const uint8_t          *context;
    size_t                  context_length;
    const uint8_t          *input;
    size_t                  input_length;
    const uint8_t          *expected_output;
    size_t                  output_length;
    psa_status_t            expected_status;
} test_data;

#define XOF_OUTPUT_LENGTH   32
#define FIRST_INPUT_LENGTH  3
#define SECOND_INPUT_LENGTH 5

static const uint8_t shake_input[] = "The quick brown fox jumps over the lazy dog";

static const uint8_t shake128_output[XOF_OUTPUT_LENGTH] = {
  0xf4, 0x20, 0x2e, 0x3c, 0x58, 0x52, 0xf9, 0x18, 0x2a, 0x04, 0x30, 0xfd, 0x81, 0x44, 0xf0, 0xa7,
  0x4b, 0x95, 0xe7, 0x41, 0x7e, 0xca, 0xe1, 0x7d, 0xb0, 0xf8, 0xcf, 0xee, 0xd0, 0xe3, 0xe6, 0x6e
};

static const uint8_t shake256_output[XOF_OUTPUT_LENGTH] = {
  0x2f, 0x67, 0x13, 0x43, 0xd9, 0xb2, 0xe1, 0x60, 0x4d, 0xc9, 0xdc, 0xf0, 0x75, 0x3e, 0x5f, 0xe1,
  0x5c, 0x7c, 0x64, 0xa0, 0xd2, 0x83, 0xcb, 0xbf, 0x72, 0x2d, 0x41, 0x1a, 0x0e, 0x36, 0xf6, 0xca
};

static const uint8_t shake256_empty_output[XOF_OUTPUT_LENGTH] = {
  0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
  0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f
};

static const uint8_t ascon_xof_input[] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16
};

static const uint8_t ascon_xof_output[XOF_OUTPUT_LENGTH] = {
  0x5a, 0xe2, 0x1e, 0x68, 0xef, 0x4f, 0xdc, 0x6f, 0xef, 0xbf, 0x60, 0x4b, 0x0b, 0xd8, 0x67, 0x24,
  0x06, 0xf6, 0xf2, 0x3f, 0x0b, 0xdf, 0x2f, 0x28, 0xe5, 0x46, 0x0b, 0x08, 0x1d, 0x90, 0x68, 0xb8
};

static const uint8_t ascon_cxof_input[] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e };

static const uint8_t ascon_cxof_context[] = {
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a };

static const uint8_t ascon_cxof_output[XOF_OUTPUT_LENGTH] = {
  0x30, 0xfe, 0x87, 0xd4, 0x5c, 0x34, 0xf1, 0x6a, 0x5a, 0x5e, 0xf7, 0x22, 0x6e, 0x77, 0xa3, 0x34,
  0xe3, 0x70, 0xce, 0xdc, 0x2e, 0xd2, 0x80, 0xe9, 0x76, 0x20, 0x04, 0xb7, 0x22, 0x97, 0x9b, 0x93
};

static const test_data check1[] = {
{
    .test_desc       = "Test psa_xof_output with SHAKE128 and 16-byte output\n",
    .alg             = PSA_ALG_SHAKE128,
    .context         = NULL,
    .context_length  = 0,
    .input           = shake_input,
    .input_length    = sizeof(shake_input) - 1,
    .expected_output = shake128_output,
    .output_length   = 16,
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_xof_output with SHAKE256 and 24-byte output\n",
    .alg             = PSA_ALG_SHAKE256,
    .context         = NULL,
    .context_length  = 0,
    .input           = shake_input,
    .input_length    = sizeof(shake_input) - 1,
    .expected_output = shake256_output,
    .output_length   = 24,
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_xof_output with ASCON-XOF128 and 32-byte output\n",
    .alg             = PSA_ALG_ASCON_XOF128,
    .context         = NULL,
    .context_length  = 0,
    .input           = ascon_xof_input,
    .input_length    = sizeof(ascon_xof_input),
    .expected_output = ascon_xof_output,
    .output_length   = sizeof(ascon_xof_output),
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_xof_output with ASCON-CXOF128 and 30-byte output\n",
    .alg             = PSA_ALG_ASCON_CXOF128,
    .context         = ascon_cxof_context,
    .context_length  = sizeof(ascon_cxof_context),
    .input           = ascon_cxof_input,
    .input_length    = sizeof(ascon_cxof_input),
    .expected_output = ascon_cxof_output,
    .output_length   = 30,
    .expected_status = PSA_SUCCESS
},
{
    .test_desc       = "Test psa_xof_output with SHAKE256 and no input\n",
    .alg             = PSA_ALG_SHAKE256,
    .context         = NULL,
    .context_length  = 0,
    .input           = NULL,
    .input_length    = 0,
    .expected_output = shake256_empty_output,
    .output_length   = sizeof(shake256_empty_output),
    .expected_status = PSA_SUCCESS
}
};
