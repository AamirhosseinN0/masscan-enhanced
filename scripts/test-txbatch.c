/*
    Unit tests for the portable transmit batch core (no raw sockets needed).
    Covers ordering, explicit/automatic flushes, copy ownership, partial
    sendmmsg-style returns, EINTR retry, fallback of only the unsent suffix,
    and disabling after repeated failures.
*/
#include "txbatch.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_STEPS 64
#define MAX_SEEN 512
#define MAX_EVENTS 32
#define DATA_CAP 64

struct Seen {
    unsigned len;
    unsigned char data[DATA_CAP];
};

struct Step {
    int ret;
    int err;
};

struct Event {
    int event;
    unsigned sent;
    unsigned total;
    int error;
};

struct Mock {
    struct Step steps[MAX_STEPS];
    unsigned nsteps;
    unsigned step;

    struct Seen sent[MAX_SEEN];
    unsigned nsent;
    struct Seen fallback[MAX_SEEN];
    unsigned nfallback;

    struct Event events[MAX_EVENTS];
    unsigned nevents;

    unsigned send_calls;
    unsigned call_counts[MAX_STEPS];
};

static int failures;

#define CHECK(condition, ...) do {                                      \
    if (!(condition)) {                                                 \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
        fprintf(stderr, __VA_ARGS__);                                   \
        fprintf(stderr, "\n");                                          \
        failures++;                                                     \
    }                                                                   \
} while (0)

static void
mock_reset(struct Mock *m)
{
    memset(m, 0, sizeof(*m));
}

static void
add_seen(struct Seen *seen, unsigned *count, const unsigned char *data,
         unsigned length)
{
    if (*count >= MAX_SEEN) {
        fprintf(stderr, "mock: too many packets\n");
        exit(2);
    }
    if (length > DATA_CAP) {
        fprintf(stderr, "mock: packet too large for test capture\n");
        exit(2);
    }
    seen[*count].len = length;
    memcpy(seen[*count].data, data, length);
    (*count)++;
}

static int
mock_send(void *ctx, const struct txbatch_packet *packets,
          unsigned count, int *error)
{
    struct Mock *m = (struct Mock *)ctx;
    struct Step step;
    unsigned i;

    if (m->send_calls < MAX_STEPS)
        m->call_counts[m->send_calls] = count;
    m->send_calls++;

    if (m->step < m->nsteps) {
        step = m->steps[m->step++];
    } else {
        step.ret = (int)count;
        step.err = 0;
    }

    if (step.ret < 0) {
        if (error != NULL)
            *error = step.err;
        return -1;
    }
    if (step.ret > (int)count) {
        fprintf(stderr, "mock: scripted return %d > count %u\n",
                step.ret, count);
        exit(2);
    }

    for (i = 0; i < (unsigned)step.ret; i++)
        add_seen(m->sent, &m->nsent, packets[i].data, packets[i].length);
    if (step.ret < (int)count && error != NULL)
        *error = step.err;
    return step.ret;
}

static void
mock_fallback(void *ctx, const unsigned char *data, unsigned length)
{
    struct Mock *m = (struct Mock *)ctx;
    add_seen(m->fallback, &m->nfallback, data, length);
}

static void
mock_notify(void *ctx, int event, unsigned sent, unsigned total, int error)
{
    struct Mock *m = (struct Mock *)ctx;

    if (m->nevents >= MAX_EVENTS) {
        fprintf(stderr, "mock: too many events\n");
        exit(2);
    }
    m->events[m->nevents].event = event;
    m->events[m->nevents].sent = sent;
    m->events[m->nevents].total = total;
    m->events[m->nevents].error = error;
    m->nevents++;
}

static struct txbatch *
make_batch(struct Mock *m, unsigned max_packets, unsigned slot_size)
{
    return txbatch_create(max_packets, slot_size, mock_send, mock_fallback,
                          mock_notify, m);
}

static void
check_sequence(const char *label, const struct Seen *seen, unsigned count,
               const char *const *expected, unsigned expected_count)
{
    unsigned i;
    unsigned common = count < expected_count ? count : expected_count;

    CHECK(count == expected_count, "%s: got %u packets, expected %u",
          label, count, expected_count);
    for (i = 0; i < common; i++) {
        size_t length = strlen(expected[i]);
        CHECK(seen[i].len == length
                  && memcmp(seen[i].data, expected[i], length) == 0,
              "%s: packet %u order/content mismatch", label, i);
    }
}

static void
test_explicit_flush_and_order(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "first", "second" };

    mock_reset(&m);
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"first", 5, 0) == 1,
          "enqueue first");
    CHECK(txbatch_pending(b) == 1, "first pending");
    CHECK(m.send_calls == 0, "no send before flush");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"second", 6, 0) == 1,
          "enqueue second");
    CHECK(txbatch_pending(b) == 2, "second pending");
    CHECK(m.send_calls == 0, "still no send before flush");

    CHECK(txbatch_flush(b) == 1, "clean flush result");
    CHECK(txbatch_pending(b) == 0, "pending cleared");
    CHECK(m.send_calls == 1, "one batch syscall");
    CHECK(m.call_counts[0] == 2, "batch held both packets");
    check_sequence("explicit flush sent", m.sent, m.nsent,
                   expected, 2);
    CHECK(m.nfallback == 0, "no fallback");
    CHECK(m.nevents == 0, "no error events");
    CHECK(!txbatch_is_disabled(b), "batch still enabled");
    txbatch_destroy(b);
}

static void
test_flush_flag_and_packet_copy(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "copy", "next" };
    unsigned char mutable_packet[4];

    mock_reset(&m);
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    memcpy(mutable_packet, "copy", 4);
    CHECK(txbatch_enqueue(b, mutable_packet, 4, 0) == 1, "enqueue copy");
    /* The caller's send buffer is reused immediately after each probe.
     * The batch must have copied the bytes, not retained the pointer. */
    memset(mutable_packet, 'X', sizeof(mutable_packet));

    CHECK(txbatch_enqueue(b, (const unsigned char *)"next", 4, 1) == 1,
          "enqueue with flush");
    CHECK(m.send_calls == 1, "flush flag sends immediately");
    CHECK(m.nsent == 2, "both packets sent");
    check_sequence("copy ownership", m.sent, m.nsent, expected, 2);
    CHECK(txbatch_pending(b) == 0, "empty after flush");
    txbatch_destroy(b);
}

static void
test_auto_flush_when_full(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "one", "two" };

    mock_reset(&m);
    b = make_batch(&m, 2, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"one", 3, 0) == 1,
          "enqueue one");
    CHECK(m.send_calls == 0, "not full yet");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"two", 3, 0) == 1,
          "enqueue two");
    CHECK(m.send_calls == 1, "full batch flushed automatically");
    check_sequence("auto flush", m.sent, m.nsent, expected, 2);
    CHECK(txbatch_pending(b) == 0, "pending after full flush");
    txbatch_destroy(b);
}

static void
test_partial_send_retried(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "a", "b", "c" };

    mock_reset(&m);
    m.steps[0].ret = 2;
    m.steps[1].ret = -1;
    m.steps[1].err = EINTR;
    m.nsteps = 2;
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"a", 1, 0) == 1, "a");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"b", 1, 0) == 1, "b");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"c", 1, 0) == 1, "c");
    CHECK(txbatch_flush(b) == 1, "partial send eventually succeeded");

    CHECK(m.send_calls == 3, "partial + EINTR + remaining calls");
    CHECK(m.call_counts[0] == 3, "first call saw all three");
    CHECK(m.call_counts[1] == 1, "second call saw only the suffix");
    CHECK(m.call_counts[2] == 1, "third call saw only the suffix");
    check_sequence("partial retry sent", m.sent, m.nsent,
                   expected, 3);
    CHECK(m.nfallback == 0, "no fallback needed");
    CHECK(m.nevents == 0, "no failure events");
    CHECK(!txbatch_is_disabled(b), "still enabled");
    txbatch_destroy(b);
}

static void
test_partial_then_error_falls_back_only_suffix(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const sent_expected[] = { "a", "b" };
    static const char *const fallback_expected[] = { "c", "d", "e" };

    mock_reset(&m);
    m.steps[0].ret = 2;
    m.steps[1].ret = -1;
    m.steps[1].err = EIO;
    m.nsteps = 2;
    b = make_batch(&m, 8, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"a", 1, 0) == 1, "a");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"b", 1, 0) == 1, "b");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"c", 1, 0) == 1, "c");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"d", 1, 0) == 1, "d");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"e", 1, 0) == 1, "e");
    CHECK(txbatch_flush(b) == 0, "flush reports fallback");

    CHECK(m.send_calls == 2, "partial then error");
    check_sequence("accepted sent", m.sent, m.nsent,
                   sent_expected, 2);
    check_sequence("unsent fell back", m.fallback, m.nfallback,
                   fallback_expected, 3);
    CHECK(txbatch_pending(b) == 0, "batch emptied after fallback");
    CHECK(!txbatch_is_disabled(b), "one failure does not disable");
    CHECK(m.nevents == 1, "one fallback event");
    if (m.nevents == 1) {
        CHECK(m.events[0].event == TXBATCH_EVENT_FALLBACK,
              "event type fallback");
        CHECK(m.events[0].sent == 2 && m.events[0].total == 5,
              "event counts");
        CHECK(m.events[0].error == EIO, "event errno");
    }
    txbatch_destroy(b);
}

static void
test_eintr_retry_bounded_without_loss(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "a", "b", "c" };

    mock_reset(&m);
    m.steps[0].ret = -1;
    m.steps[0].err = EINTR;
    m.steps[1].ret = -1;
    m.steps[1].err = EINTR;
    m.nsteps = 2;
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"a", 1, 0) == 1, "a");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"b", 1, 0) == 1, "b");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"c", 1, 0) == 1, "c");
    CHECK(txbatch_flush(b) == 1, "retry after EINTR succeeds");
    CHECK(m.send_calls == 3, "two EINTRs then success");
    check_sequence("EINTR retry", m.sent, m.nsent, expected, 3);
    CHECK(m.nfallback == 0, "no fallback after successful retry");
    CHECK(m.nevents == 0, "no events after successful retry");
    txbatch_destroy(b);
}

static void
test_eintr_retry_limit_falls_back(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "a", "b", "c" };
    unsigned i;

    mock_reset(&m);
    for (i = 0; i < 9; i++) {
        m.steps[i].ret = -1;
        m.steps[i].err = EINTR;
    }
    m.nsteps = 9;
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"a", 1, 0) == 1, "a");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"b", 1, 0) == 1, "b");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"c", 1, 0) == 1, "c");
    CHECK(txbatch_flush(b) == 0, "exhausted EINTR retries fall back");
    CHECK(m.send_calls == 9, "initial call plus eight EINTR retries");
    CHECK(m.nsent == 0, "no packet accepted before fallback");
    check_sequence("EINTR exhaustion fallback", m.fallback, m.nfallback,
                   expected, 3);
    CHECK(txbatch_pending(b) == 0, "batch emptied after fallback");
    CHECK(!txbatch_is_disabled(b), "one failed batch does not disable");
    CHECK(m.nevents == 1
              && m.events[0].event == TXBATCH_EVENT_FALLBACK
              && m.events[0].error == EINTR,
          "fallback event reports EINTR");
    txbatch_destroy(b);
}

static void
test_disabled_after_three_failures(void)
{
    struct Mock m;
    struct txbatch *b;
    unsigned i;

    mock_reset(&m);
    for (i = 0; i < 3; i++) {
        m.steps[i].ret = -1;
        m.steps[i].err = ENOBUFS;
    }
    m.nsteps = 3;
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    for (i = 0; i < 3; i++) {
        char packet[2];
        packet[0] = (char)('a' + i);
        packet[1] = 0;
        CHECK(txbatch_enqueue(b, (const unsigned char *)packet, 1, 1) == 1,
              "enqueue during failure %u is still handled", i);
    }

    CHECK(txbatch_is_disabled(b), "disabled after three failures");
    CHECK(m.send_calls == 3, "three failed sendmmsg attempts");
    CHECK(m.nfallback == 3, "all three packets reached fallback");
    CHECK(m.nevents == 4, "three fallback events + one disabled event");
    if (m.nevents == 4) {
        CHECK(m.events[0].event == TXBATCH_EVENT_FALLBACK,
              "first event fallback");
        CHECK(m.events[3].event == TXBATCH_EVENT_DISABLED,
              "last event disabled");
        CHECK(m.events[3].sent == 1 && m.events[3].total == 1,
              "disabled event counts");
    }

    CHECK(txbatch_enqueue(b, (const unsigned char *)"z", 1, 1) == 0,
          "disabled batch returns 0 so caller uses libpcap directly");
    CHECK(m.send_calls == 3 && m.nfallback == 3,
          "disabled batch makes no further send/fallback calls");
    txbatch_destroy(b);
}

static void
test_failure_count_is_consecutive(void)
{
    struct Mock m;
    struct txbatch *b;

    mock_reset(&m);
    /* failure, success, failure, success: never three in a row. */
    m.steps[0].ret = -1;
    m.steps[0].err = ENOBUFS;
    m.steps[1].ret = 1;
    m.steps[2].ret = -1;
    m.steps[2].err = EIO;
    m.steps[3].ret = 1;
    m.nsteps = 4;
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"a", 1, 1) == 1, "a");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"b", 1, 1) == 1, "b");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"c", 1, 1) == 1, "c");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"d", 1, 1) == 1, "d");

    CHECK(!txbatch_is_disabled(b), "disjoint failures must not disable");
    CHECK(m.send_calls == 4, "one send attempt per flush");
    CHECK(m.nfallback == 2, "only the two failed packets fell back");
    txbatch_destroy(b);
}

static void
test_oversize_flushes_pending_before_caller_fallback(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "ok" };

    mock_reset(&m);
    b = make_batch(&m, 4, 4);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"ok", 2, 0) == 1,
          "queue small packet");
    CHECK(txbatch_pending(b) == 1, "small packet pending");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"toolong", 7, 0) == 0,
          "oversize packet delegated to caller");

    CHECK(txbatch_pending(b) == 0, "pending flushed before oversize");
    CHECK(m.send_calls == 1, "pending batch sent");
    check_sequence("pending before caller fallback", m.sent, m.nsent,
                   expected, 1);
    CHECK(m.nfallback == 0, "module does not send oversize twice");
    txbatch_destroy(b);
}

static void
test_oversize_after_failed_pending_flush_keeps_order(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "ok" };

    mock_reset(&m);
    m.steps[0].ret = -1;
    m.steps[0].err = EIO;
    m.nsteps = 1;
    b = make_batch(&m, 4, 4);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_enqueue(b, (const unsigned char *)"ok", 2, 0) == 1,
          "queue small packet");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"toolong", 7, 0) == 0,
          "oversize packet delegated to caller");

    CHECK(m.send_calls == 1, "pending batch tried once before delegation");
    check_sequence("failed pending batch fell back first",
                   m.fallback, m.nfallback, expected, 1);
    CHECK(m.nsent == 0, "pending packet was not accepted by transport");
    CHECK(!txbatch_is_disabled(b), "single failure leaves batch usable");
    CHECK(txbatch_pending(b) == 0, "no pending packet left behind");
    txbatch_destroy(b);
}

static void
test_zero_length_and_empty_flush(void)
{
    struct Mock m;
    struct txbatch *b;

    mock_reset(&m);
    b = make_batch(&m, 4, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    CHECK(txbatch_flush(b) == 1, "empty flush is a no-op");
    CHECK(m.send_calls == 0, "empty flush made no syscall");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"", 0, 0) == 0,
          "zero-length packet delegated to caller");
    CHECK(m.send_calls == 0 && m.nfallback == 0,
          "zero-length packet not sent by batch");
    txbatch_destroy(b);
}

static void
test_direct_slot_fill_and_commit(void)
{
    struct Mock m;
    struct txbatch *b;
    unsigned char *slot;
    unsigned capacity = 0;
    static const char *const expected[] = { "direct-one", "direct-two" };

    mock_reset(&m);
    b = make_batch(&m, 4, 16);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve first slot");
    CHECK(capacity == 16, "reserve reports slot capacity");
    CHECK(txbatch_pending(b) == 0, "reserved slot not published");
    CHECK(m.send_calls == 0, "no send while filling slot");
    if (slot != NULL)
        memcpy(slot, "direct-one", 10);

    /* A second reservation or a normal enqueue must not disturb the slot
     * being filled by the single producer. */
    CHECK(txbatch_reserve(b, &capacity) == NULL,
          "second reservation rejected while outstanding");
    CHECK(txbatch_enqueue(b, (const unsigned char *)"x", 1, 0) == 0,
          "enqueue rejected while reservation outstanding");
    CHECK(txbatch_pending(b) == 0, "rejected enqueue queued nothing");

    CHECK(txbatch_commit(b, 10, 0) == 1, "commit first direct slot");
    CHECK(txbatch_pending(b) == 1, "committed packet pending");
    CHECK(m.send_calls == 0, "commit without flush does not send");

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL && capacity == 16, "reserve second slot");
    if (slot != NULL)
        memcpy(slot, "direct-two", 10);
    CHECK(txbatch_commit(b, 10, 0) == 1, "commit second direct slot");
    CHECK(txbatch_flush(b) == 1, "flush both direct packets");
    CHECK(m.send_calls == 1 && m.call_counts[0] == 2,
          "both direct packets in one batch");
    check_sequence("direct slot fill", m.sent, m.nsent, expected, 2);
    CHECK(m.nfallback == 0 && m.nevents == 0,
          "direct slot success has no fallback");
    txbatch_destroy(b);
}

static void
test_direct_slot_invalid_and_cancel(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const expected[] = { "after" };
    unsigned char *slot;
    unsigned capacity = 0;

    mock_reset(&m);
    b = make_batch(&m, 4, 16);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve for zero-length commit");
    CHECK(txbatch_commit(b, 0, 0) == 0,
          "zero-length commit refused");
    CHECK(txbatch_pending(b) == 0 && m.send_calls == 0,
          "zero-length commit published nothing");
    CHECK(txbatch_commit(b, 5, 0) == 0,
          "commit without reservation refused");

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve for oversize commit");
    CHECK(txbatch_commit(b, capacity + 1u, 1) == 0,
          "oversize commit refused");
    CHECK(txbatch_pending(b) == 0 && m.send_calls == 0,
          "oversize commit sent nothing");

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve for cancel");
    if (slot != NULL)
        memcpy(slot, "cancelled", 9);
    txbatch_cancel(b);
    CHECK(txbatch_pending(b) == 0 && m.send_calls == 0,
          "cancel leaves no queued packet");
    CHECK(txbatch_commit(b, 9, 1) == 0,
          "commit after cancel refused");

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve after cancel");
    if (slot != NULL)
        memcpy(slot, "after", 5);
    CHECK(txbatch_commit(b, 5, 1) == 1, "commit with flush");
    CHECK(m.send_calls == 1 && m.call_counts[0] == 1,
          "flush commit sent one packet");
    check_sequence("after cancel", m.sent, m.nsent, expected, 1);
    txbatch_destroy(b);
}

static void
test_direct_slot_auto_flush_and_failure_recovery(void)
{
    struct Mock m;
    struct txbatch *b;
    static const char *const first_expected[] = { "one", "two" };
    static const char *const fallback_expected[] = { "direct" };
    static const char *const recovery_expected[] = { "one", "two", "recovered" };
    unsigned char *slot;
    unsigned capacity = 0;

    mock_reset(&m);
    b = make_batch(&m, 2, 16);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve one");
    if (slot != NULL)
        memcpy(slot, "one", 3);
    CHECK(txbatch_commit(b, 3, 0) == 1, "commit one");
    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve two");
    if (slot != NULL)
        memcpy(slot, "two", 3);
    CHECK(txbatch_commit(b, 3, 0) == 1, "commit two auto-flushes full batch");
    CHECK(m.send_calls == 1 && m.call_counts[0] == 2,
          "full direct batch flushed automatically");
    check_sequence("direct auto flush", m.sent, m.nsent,
                   first_expected, 2);

    /* A direct commit that fails follows the same ordered fallback and
     * remains usable until the consecutive-failure limit is reached. */
    m.steps[m.step].ret = -1;
    m.steps[m.step].err = EIO;
    m.nsteps = m.step + 1;
    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve failing direct packet");
    if (slot != NULL)
        memcpy(slot, "direct", 6);
    CHECK(txbatch_commit(b, 6, 1) == 1,
          "failed direct commit is handled via fallback");
    check_sequence("direct failure fallback", m.fallback, m.nfallback,
                   fallback_expected, 1);
    CHECK(!txbatch_is_disabled(b), "one direct failure leaves batch enabled");
    CHECK(txbatch_pending(b) == 0, "failed direct batch emptied");

    slot = txbatch_reserve(b, &capacity);
    CHECK(slot != NULL, "reserve after one direct failure");
    if (slot != NULL)
        memcpy(slot, "recovered", 9);
    CHECK(txbatch_commit(b, 9, 1) == 1, "commit recovery packet");
    check_sequence("direct failure recovery", m.sent, m.nsent,
                   recovery_expected, 3);
    CHECK(m.nfallback == 1, "only the failed packet fell back");
    txbatch_destroy(b);
}

static void
test_production_batch_size_full_and_flush(void)
{
    struct Mock m;
    struct txbatch *b;
    unsigned i;

    mock_reset(&m);
    b = make_batch(&m, 256, 8);
    CHECK(b != NULL, "create failed");
    if (b == NULL)
        return;

    for (i = 0; i < 300; i++) {
        unsigned char packet[2];
        packet[0] = (unsigned char)(i & 0xff);
        packet[1] = (unsigned char)((i >> 8) & 0xff);
        CHECK(txbatch_enqueue(b, packet, 2, 0) == 1, "enqueue %u", i);
    }
    CHECK(m.send_calls == 1, "256 packets flushed automatically");
    CHECK(m.call_counts[0] == 256, "first syscall had 256 messages");
    CHECK(txbatch_pending(b) == 44, "44 packets remain");
    CHECK(txbatch_flush(b) == 1, "final flush");
    CHECK(m.send_calls == 2, "second syscall for remainder");
    CHECK(m.call_counts[1] == 44, "second syscall had 44 messages");
    CHECK(m.nsent == 300, "all 300 packets sent once");
    txbatch_destroy(b);
}

static void
test_invalid_create_and_null_helpers(void)
{
    struct Mock m;

    mock_reset(&m);
    CHECK(txbatch_create(0, 8, mock_send, mock_fallback, mock_notify, &m)
              == NULL, "zero max rejected");
    CHECK(txbatch_create(4, 0, mock_send, mock_fallback, mock_notify, &m)
              == NULL, "zero slot rejected");
    CHECK(txbatch_create(4, 8, NULL, mock_fallback, mock_notify, &m)
              == NULL, "missing send callback rejected");
    CHECK(txbatch_pending(NULL) == 0, "null pending");
    CHECK(txbatch_flush(NULL) == 1, "null flush");
    CHECK(txbatch_is_disabled(NULL) == 1, "null disabled");
    CHECK(txbatch_enqueue(NULL, (const unsigned char *)"x", 1, 1) == 0,
          "null enqueue delegated");
    CHECK(txbatch_enqueue(NULL, NULL, 0, 1) == 0,
          "null packet delegated");
    txbatch_destroy(NULL);
}

int
main(void)
{
    test_explicit_flush_and_order();
    test_flush_flag_and_packet_copy();
    test_auto_flush_when_full();
    test_partial_send_retried();
    test_partial_then_error_falls_back_only_suffix();
    test_eintr_retry_bounded_without_loss();
    test_eintr_retry_limit_falls_back();
    test_disabled_after_three_failures();
    test_failure_count_is_consecutive();
    test_oversize_flushes_pending_before_caller_fallback();
    test_oversize_after_failed_pending_flush_keeps_order();
    test_zero_length_and_empty_flush();
    test_direct_slot_fill_and_commit();
    test_direct_slot_invalid_and_cancel();
    test_direct_slot_auto_flush_and_failure_recovery();
    test_production_batch_size_full_and_flush();
    test_invalid_create_and_null_helpers();

    if (failures != 0) {
        fprintf(stderr, "RESULT: %d txbatch check(s) FAILED\n", failures);
        return 1;
    }
    printf("RESULT: all txbatch cases passed\n");
    return 0;
}
