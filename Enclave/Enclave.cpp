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
#include <stdio.h> /* vsnprintf */

#include "Enclave.h"
#include "Enclave_t.h" /* print_string */

#include "string.h"
#include "sgx_utils.h"
#include "sgx_trts.h"
#include "sgx_tcrypto.h"
#include "sgx_thread.h"
#include "Messages.h"

#define MAX_ID_LEN 32
#define MAX_COUNTER 0x80000000

static int verified_peer = 0;
static int peer_verified_me = 0;

static char my_id[MAX_ID_LEN + 1] = {0};
static uint8_t prev_block[HASH_LEN] = {0}; // all zeros genesis block
static uint8_t prev_prev[HASH_LEN] = {0};  // parent of prev_block, for checking ties
static volatile int interrupted = 0;
static sgx_thread_mutex_t chain_mutex = SGX_THREAD_MUTEX_INITIALIZER;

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

// Computes block = SHA256(miner_id || parent)
static void compute_block(const char *miner_id, const uint8_t *parent, uint8_t *block)
{
    uint8_t data[MAX_ID_LEN + HASH_LEN];
    size_t id_len = strnlen(miner_id, MAX_ID_LEN);
    memcpy(data, miner_id, id_len);
    memcpy(data + id_len, parent, HASH_LEN);
    sgx_sha256_msg(data, id_len + HASH_LEN, (sgx_sha256_hash_t *)block);
}

// Returns 1 if block was mined by miner_id on top of parent
static int extends(const char *miner_id, const uint8_t *parent, const uint8_t *block)
{
    uint8_t expected[HASH_LEN];
    compute_block(miner_id, parent, expected);
    return memcmp(expected, block, HASH_LEN) == 0;
}

static void print_block(const char *miner_id, const uint8_t *block)
{
    printf("miner %s mined block 0x", miner_id);
    print_hex(block, HASH_LEN);
}

// Stores the miner ID.
// Implemented inside Enclave because blocks are mined in the enclave, so the App cannot mine under another ID.
void ecall_init(const char *miner_id)
{
    strncpy(my_id, miner_id, MAX_ID_LEN);
}

// Sends our target info so the peer can create a report only we can verify.
// Implemented inside Enclave because an enclave's own identity is only available to enclave code.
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
// Implemented inside Enclave because reports can only be created by enclave code.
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
// Implemented inside Enclave because it needs the enclave's report key, and the App must not be able to fake the result.
void ecall_handle_report(const sgx_report_t *report)
{
    printf("Received Report...\n");
    if (sgx_verify_report(report) != SGX_SUCCESS ||
        memcmp(&report->body.mr_enclave, &sgx_self_report()->body.mr_enclave,
               sizeof(sgx_measurement_t)) != 0)
    {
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

// One mining round counts down a random counter (secure timer) and mines the next
// block, unless a valid peer block interrupts the countdown.
// Implemented inside Enclave because an untrusted timer could simply be skipped by a cheating miner.
void ecall_mine()
{
    uint32_t counter;
    sgx_read_rand((uint8_t *)&counter, sizeof(counter));
    counter %= MAX_COUNTER;

    interrupted = 0;
    while (counter > 0 && !interrupted)
        counter--;

    // Lock mutex to prevent a peer block from being adopted while we mine our own block.
    sgx_thread_mutex_lock(&chain_mutex);
    if (!interrupted)
    {
        memcpy(prev_prev, prev_block, HASH_LEN);
        compute_block(my_id, prev_prev, prev_block);
        print_block(my_id, prev_block);

        uint8_t msg[HASH_LEN + MAX_ID_LEN + 1];
        size_t id_len = strlen(my_id);
        memcpy(msg, prev_block, HASH_LEN);
        memcpy(msg + HASH_LEN, my_id, id_len + 1);
        send_msg(MSG_BLOCK, msg, HASH_LEN + id_len + 1);
    }
    sgx_thread_mutex_unlock(&chain_mutex);
}

// Verifies a peer block; if valid, adopts it as the new chain head and restarts the timer.
// A tie (both mined on the same parent) is resolved by keeping the smaller hash on both sides.
// Implemented inside Enclave because the chain head is trusted state that only verified blocks may change.
void ecall_receive_block(const uint8_t *block, const char *miner_id)
{
    if (!verified_peer)
        return;

    // Lock mutex to prevent our own block from being adopted while we verify a peer block.
    sgx_thread_mutex_lock(&chain_mutex);
    if (extends(miner_id, prev_block, block))
    {
        memcpy(prev_prev, prev_block, HASH_LEN);
        memcpy(prev_block, block, HASH_LEN);
        print_block(miner_id, block);
        interrupted = 1;
    }
    // Tie-breaking: if both blocks extend the same parent, keep the smaller hash.
    else if (extends(miner_id, prev_prev, block) && memcmp(block, prev_block, HASH_LEN) < 0)
    {
        memcpy(prev_block, block, HASH_LEN);
        print_block(miner_id, block);
        interrupted = 1;
    }
    sgx_thread_mutex_unlock(&chain_mutex);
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