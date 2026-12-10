
# Test failure analysis document

This file records failures identified before the repository transfer when testing REL v1.8 on tgt_dev_apis_tfm_an521 with TF-M commit cec79b0328125b6730879966261ddf1a869440c4. These observations apply to that implementation revision; they do not describe the status of current TF-M or Mbed TLS releases.
The reason for each failing test is listed here in this file.

## Known Failures

CRYPTO:

| Test | Fail description                                                                | Github issue |
|------|---------------------------------------------------------------------------------| ------------ |
|test_c024 <br />test_c025 <br />test_c046<br /> test_c047<br /> test_c050<br /> test_c051 | Enabling the ARCH_TEST_ARIA configuration to test the ARIA key type will cause the failure. | https://github.com/Mbed-TLS/mbedtls/pull/8763 |
|test_c064 | psa_hash_suspend is unimplemented in TF-M/mbed-crypto. So the test has not been verified. |  |
|test_c065 | psa_hash_resume is unimplemented in TF-M/mbed-crypto. So the test has not been verified. |  |
|test_c067 | psa_key_derivation_verify_bytes is unimplemented in TF-M/mbed-crypto. So the test has not been verified. | https://github.com/Mbed-TLS/mbedtls/issues/7135 |
|test_c068 | psa_key_derivation_verify_key is unimplemented in TF-M/mbed-crypto. So the test has not been verified. | https://github.com/Mbed-TLS/mbedtls/issues/7135 |

## Current Release Skipped Tests

CRYPTO:

The following tests could not be validated for the CRYPTO v1.4.1 ACS BETA release because no reference implementation supporting these APIs was available:

| Test | Skip description |
|------|------------------|
| test_c082 | No reference implementation was available. |
| test_c083 | No reference implementation was available. |
| test_c084 | No reference implementation was available. |
| test_c085 | No reference implementation was available. |

## License

The PSA API Compliance tests are distributed under the Apache License, Version 2.0.

--------------

*Copyright (c) 2021-2024, 2026, Arm Limited and Contributors. All rights reserved.*

*Copyright 2026 GlobalPlatform, Inc. and contributors*
