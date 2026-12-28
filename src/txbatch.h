/*
    Bounded transmit batch queue.

    Packets are copied into fixed slots and handed to a transport callback
    as one ordered batch. The transport reports how many leading packets it
    accepted; a short/partial send is retried for the remainder, and any
    packets still unsent after a real error are passed to the fallback
    callback (normally libpcap pcap_sendpacket). Nothing is dropped in the
    batch layer.

    This module is platform-neutral so its ordering, partial-send, retry,
    fallback and disable behavior can be unit-tested without raw sockets.
    It is single-producer only: masscan's TX thread owns the adapter and the
    RX thread hands transmit work to it through stack-queue.c.
*/
#ifndef TXBATCH_H
#define TXBATCH_H

struct txbatch_packet {
    const unsigned char *data;
    unsigned length;
};

struct txbatch;

/* Direct-slot API:
 *
 * A producer that has to build a packet in memory can build it straight
 * into a free batch slot instead of allocating its own temporary buffer
 * and copying it through txbatch_enqueue(). Single-producer only: while a
 * reservation is outstanding, no other reserve/commit/cancel/enqueue/flush
 * call may be made on the batch.
 *
 * txbatch_reserve() returns a writable slot (and its capacity), making room
 * first if the batch is full. It returns NULL if the batch is disabled or
 * already has an outstanding reservation.
 *
 * txbatch_commit() publishes length bytes written into the reserved slot.
 * length must be 1..capacity; an invalid length cancels the reservation and
 * returns 0 (the caller must handle the packet through its own path, after
 * flushing queued packets first if order matters). Otherwise the packet is
 * queued or flushed according to flush, and 1 is returned.
 *
 * txbatch_cancel() drops an unpublished reservation without changing any
 * already queued packets.
 */
unsigned char *txbatch_reserve(struct txbatch *batch, unsigned *capacity);
int txbatch_commit(struct txbatch *batch, unsigned length, unsigned flush);
void txbatch_cancel(struct txbatch *batch);

/*
 * Send one ordered batch. Return the number of leading packets accepted
 * (0..count), or a negative value on error with *error set to an errno.
 * If some leading packets were accepted and a later one failed, return the
 * accepted count; the caller will ask again for the remaining suffix.
 */
typedef int (*txbatch_send_fn)(
    void *ctx,
    const struct txbatch_packet *packets,
    unsigned count,
    int *error);

/*
 * Deliver one packet that the transport could not accept. This is the
 * accuracy fallback (libpcap pcap_sendpacket in masscan).
 */
typedef void (*txbatch_fallback_fn)(
    void *ctx,
    const unsigned char *data,
    unsigned length);

enum txbatch_event {
    TXBATCH_EVENT_FALLBACK = 1, /* transport error; unsent suffix fell back */
    TXBATCH_EVENT_DISABLED = 2  /* repeated failures; stop using this batch */
};

/*
 * Notification callback. For FALLBACK, sent/total describe the failed
 * batch and error is the transport errno. For DISABLED, sent == total and
 * error repeats the last error.
 */
typedef void (*txbatch_notify_fn)(
    void *ctx,
    int event,
    unsigned sent,
    unsigned total,
    int error);

#define TXBATCH_MAX_FAILURES 3

/*
 * Create a batch holding max_packets packets of at most slot_size bytes.
 * Returns NULL on invalid sizes or allocation failure.
 */
struct txbatch *txbatch_create(
    unsigned max_packets,
    unsigned slot_size,
    txbatch_send_fn send_packets,
    txbatch_fallback_fn fallback,
    txbatch_notify_fn notify,
    void *ctx);

void txbatch_destroy(struct txbatch *batch);

/*
 * Queue/copy one packet.
 *
 * Return 1 if the batch took responsibility for the packet (it is queued,
 * or was sent/flushed through send or fallback). Return 0 if the caller
 * must send this packet through its own path (oversize/zero length while
 * the batch is usable, or the batch is already disabled). Any packets
 * queued before an oversized packet are flushed before returning 0, so
 * caller fallback preserves wire order.
 *
 * flush=1 sends the batch immediately; otherwise it is sent when full or
 * when txbatch_flush() is called.
 */
int txbatch_enqueue(
    struct txbatch *batch,
    const unsigned char *packet,
    unsigned length,
    unsigned flush);

/* Flush queued packets. Returns 1 if nothing needed fallback, 0 otherwise. */
int txbatch_flush(struct txbatch *batch);

unsigned txbatch_pending(const struct txbatch *batch);
int txbatch_is_disabled(const struct txbatch *batch);

#endif
