/*
    Bounded transmit batch queue with ordered partial-send recovery.
    See txbatch.h for the contract. No platform-specific headers belong
    here; the socket/sendmmsg transport lives in rawsock.c on Linux.
*/
#include "txbatch.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define TXBATCH_MAX_INTR_RETRIES 8

struct txbatch {
    unsigned max_packets;
    unsigned slot_size;
    unsigned count;
    unsigned failures;
    unsigned reserved;      /* a direct slot is being filled by the caller */
    unsigned reserved_slot;
    int disabled;

    unsigned char *storage;
    struct txbatch_packet *packets;

    txbatch_send_fn send_packets;
    txbatch_fallback_fn fallback;
    txbatch_notify_fn notify;
    void *ctx;
};

struct txbatch *
txbatch_create(
    unsigned max_packets,
    unsigned slot_size,
    txbatch_send_fn send_packets,
    txbatch_fallback_fn fallback,
    txbatch_notify_fn notify,
    void *ctx)
{
    struct txbatch *batch;
    size_t storage_size;

    if (max_packets == 0 || slot_size == 0 || send_packets == NULL)
        return NULL;
    if ((size_t)max_packets > ((size_t)-1) / (size_t)slot_size)
        return NULL;

    batch = (struct txbatch *)calloc(1, sizeof(*batch));
    if (batch == NULL)
        return NULL;

    storage_size = (size_t)max_packets * (size_t)slot_size;
    batch->storage = (unsigned char *)malloc(storage_size);
    batch->packets = (struct txbatch_packet *)calloc(
                                max_packets, sizeof(*batch->packets));
    if (batch->storage == NULL || batch->packets == NULL) {
        free(batch->storage);
        free(batch->packets);
        free(batch);
        return NULL;
    }

    batch->max_packets = max_packets;
    batch->slot_size = slot_size;
    batch->send_packets = send_packets;
    batch->fallback = fallback;
    batch->notify = notify;
    batch->ctx = ctx;
    return batch;
}

void
txbatch_destroy(struct txbatch *batch)
{
    if (batch == NULL)
        return;
    free(batch->storage);
    free(batch->packets);
    free(batch);
}

static void
txbatch_flush_internal(struct txbatch *batch)
{
    unsigned total = batch->count;
    unsigned sent = 0;
    unsigned retries = 0;
    unsigned i;
    int failed = 0;
    int error = 0;

    if (total == 0)
        return;

    while (sent < total) {
        int n;
        unsigned accepted;

        error = 0;
        n = batch->send_packets(batch->ctx, &batch->packets[sent],
                                total - sent, &error);
        if (n > 0) {
            accepted = (unsigned)n;
            if (accepted > total - sent)
                accepted = total - sent;
            sent += accepted;
            retries = 0;
            continue;
        }

        /* A signal interrupted sendmmsg before it accepted anything.
         * Retry a bounded number of times; if signals keep arriving,
         * fall back rather than spin or drop. */
        if (n < 0 && error == EINTR && retries < TXBATCH_MAX_INTR_RETRIES) {
            retries++;
            continue;
        }

        if (error == 0)
            error = EIO;
        failed = 1;
        break;
    }

    if (!failed) {
        /* Only a fully successful batch breaks a run of failures. */
        batch->failures = 0;
        batch->count = 0;
        return;
    }

    if (batch->notify != NULL)
        batch->notify(batch->ctx, TXBATCH_EVENT_FALLBACK,
                      sent, total, error);

    /* Only the suffix that the transport did not accept goes through the
     * fallback. Packets already accepted must not be sent twice. */
    if (batch->fallback != NULL) {
        for (i = sent; i < total; i++)
            batch->fallback(batch->ctx, batch->packets[i].data,
                            batch->packets[i].length);
    }

    batch->failures++;
    if (batch->failures >= TXBATCH_MAX_FAILURES) {
        batch->disabled = 1;
        if (batch->notify != NULL)
            batch->notify(batch->ctx, TXBATCH_EVENT_DISABLED,
                          total, total, error);
    }
    batch->count = 0;
}

int
txbatch_enqueue(
    struct txbatch *batch,
    const unsigned char *packet,
    unsigned length,
    unsigned flush)
{
    unsigned slot;
    unsigned char *destination;

    if (batch == NULL || batch->disabled || batch->reserved)
        return 0;

    /* The transport slot cannot hold this packet. Flush everything queued
     * before it, then let the caller send this packet through its normal
     * path so ordering is preserved. */
    if (packet == NULL || length == 0 || length > batch->slot_size) {
        txbatch_flush_internal(batch);
        return 0;
    }

    if (batch->count >= batch->max_packets) {
        txbatch_flush_internal(batch);
        if (batch->disabled)
            return 0;
    }

    slot = batch->count;
    destination = batch->storage + (size_t)slot * (size_t)batch->slot_size;
    memcpy(destination, packet, length);
    batch->packets[slot].data = destination;
    batch->packets[slot].length = length;
    batch->count++;

    if (flush || batch->count >= batch->max_packets)
        txbatch_flush_internal(batch);

    /* The packet was either accepted by the transport, queued, or
     * delivered through fallback during a flush above. */
    return 1;
}

int
txbatch_flush(struct txbatch *batch)
{
    if (batch == NULL)
        return 1;
    if (batch->disabled || batch->reserved)
        return 0;
    if (batch->count == 0)
        return 1;

    txbatch_flush_internal(batch);
    return batch->failures == 0;
}

unsigned char *
txbatch_reserve(struct txbatch *batch, unsigned *capacity)
{
    if (batch == NULL || batch->disabled || batch->reserved)
        return NULL;

    /* Make room first. A failed flush below the disable threshold leaves
     * the batch empty and usable, with its unsent packets already handled
     * by the fallback callback. */
    if (batch->count >= batch->max_packets) {
        txbatch_flush_internal(batch);
        if (batch->disabled)
            return NULL;
    }

    batch->reserved = 1;
    batch->reserved_slot = batch->count;
    if (capacity != NULL)
        *capacity = batch->slot_size;
    return batch->storage
           + (size_t)batch->reserved_slot * (size_t)batch->slot_size;
}

int
txbatch_commit(struct txbatch *batch, unsigned length, unsigned flush)
{
    unsigned slot;

    if (batch == NULL || !batch->reserved)
        return 0;

    slot = batch->reserved_slot;
    batch->reserved = 0;

    if (length == 0 || length > batch->slot_size) {
        /* Nothing was published. The caller still owns this packet and
         * must send it through its own path, preserving order. */
        return 0;
    }

    batch->packets[slot].data = batch->storage
                                + (size_t)slot * (size_t)batch->slot_size;
    batch->packets[slot].length = length;
    batch->count++;

    if (flush || batch->count >= batch->max_packets)
        txbatch_flush_internal(batch);

    return 1;
}

void
txbatch_cancel(struct txbatch *batch)
{
    if (batch != NULL)
        batch->reserved = 0;
}

unsigned
txbatch_pending(const struct txbatch *batch)
{
    return batch != NULL ? batch->count : 0;
}

int
txbatch_is_disabled(const struct txbatch *batch)
{
    return batch == NULL ? 1 : batch->disabled;
}
