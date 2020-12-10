/**
 * \file mbedtls_alt_sha1.h
 *
 * \brief SHA-1 cryptographic hash function
 *
 *  Copyright (c) 2006 [redacted]
 *  SPDX-License-Identifier: Apache-2.0
 *  Copyright 2017 NXP. Not a Contribution
 *
 *  Licensed under the Apache License, Version 2.0 (the "License"); you may
 *  not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  [redacted-url]
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 *  WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 *  This file is part of mbed TLS ([redacted-url])
 */
#ifndef MBEDTLS_SHA1_ALT_H
#define MBEDTLS_SHA1_ALT_H

#ifdef __cplusplus
extern "C" {
#endif

#if defined(MBEDTLS_FREESCALE_LTC_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context ltc_hash_ctx_t

#elif defined(MBEDTLS_FREESCALE_LPC_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context sha_ctx_t

#elif defined(MBEDTLS_FREESCALE_CAAM_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context caam_hash_ctx_t

#elif defined(MBEDTLS_FREESCALE_CAU3_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context cau3_hash_ctx_t

#elif defined(MBEDTLS_FREESCALE_DCP_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context dcp_hash_ctx_t

#elif defined(MBEDTLS_FREESCALE_HASHCRYPT_SHA1)

/**
 * \brief          SHA-1 context structure
 */
#define mbedtls_sha1_context hashcrypt_hash_ctx_t

#endif /* MBEDTLS_FREESCALE_LTC_SHA1 */

#ifdef __cplusplus
}
#endif

#endif /* MBEDTLS_SHA1_ALT_H */
