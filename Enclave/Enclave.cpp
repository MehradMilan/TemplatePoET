/*
 * Copyright (C) 2011-2018 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */


#include <stdarg.h>
#include <stdio.h>      /* vsnprintf */

#include "Enclave.h"
#include "Enclave_t.h"  /* print_string */

#include "string.h"
#include "sgx_utils.h"
#include "Messages.h"

static int verified_peer = 0;
static int peer_verified_me = 0;

// Prints a byte array as hex
static void print_hex(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        printf("%02x", buf[i]);
    printf("\n");
}

// Sends [type | data] to the peer through the App, since enclaves cannot use sockets
static void send_msg(char type, const void *data, size_t len)
{
    char msg[1 + sizeof(sgx_target_info_t)];
    msg[0] = type;
    memcpy(msg + 1, data, len);
    int ret;
    ocall_send_data(&ret, msg, 1 + len);
}

// Sends our target info so the peer can create a report only we can verify.
// Inside: an enclave's own identity is only available to enclave code.
void ecall_start_attestation()
{
    printf("Initiated Attestation...\n");
    printf("Enclave measurement: 0x");
    print_hex(sgx_self_report()->body.mr_enclave.m, SGX_HASH_SIZE);

    sgx_target_info_t target_info;
    sgx_self_target(&target_info);
    send_msg(MSG_TARGET_INFO, &target_info, sizeof(target_info));
}

// Creates a report about this enclave, targeted at the peer, and sends it.
// Inside: reports can only be created by enclave code.
void ecall_handle_target_info(const sgx_target_info_t *target_info)
{
    printf("Received MRENCLAVE...\n");
    sgx_report_t report;
    sgx_create_report(target_info, NULL, &report);
    printf("Created Report...\n");
    send_msg(MSG_REPORT, &report, sizeof(report));
}

// Verifies the peer's report (valid MAC: genuine enclave on this platform,
// same MRENCLAVE: same code) and acknowledges it.
// Inside: needs the enclave's report key, and the App must not be able to fake the result.
void ecall_handle_report(const sgx_report_t *report)
{
    printf("Received Report...\n");
    if (sgx_verify_report(report) != SGX_SUCCESS ||
        memcmp(&report->body.mr_enclave, &sgx_self_report()->body.mr_enclave,
               sizeof(sgx_measurement_t)) != 0) {
        printf("Verification failed!\n");
        return;
    }
    printf("Verified Report...\n");
    verified_peer = 1;

    char ack = MSG_ACK;
    int ret;
    ocall_send_data(&ret, &ack, 1);
}

// Records that the peer has verified our report
void ecall_handle_ack()
{
    peer_verified_me = 1;
}

// Returns 1 once both directions of the attestation succeeded
int ecall_is_attested()
{
    return verified_peer && peer_verified_me;
}

void printf(const char *fmt, ...)
{
    char buf[BUFSIZ] = {'\0'};
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    ocall_print_string(buf);
}