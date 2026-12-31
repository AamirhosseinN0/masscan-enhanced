#ifndef RAWSOCK_ADAPTER_H
#define RAWSOCK_ADAPTER_H

#include <stdint.h>

struct txbatch;

struct Adapter
{
    struct pcap *pcap;
    struct pcap_send_queue *sendq;
    struct __pfring *ring;
    unsigned is_packet_trace:1; /* is --packet-trace option set? */
    unsigned is_vlan:1;
    unsigned vlan_id;
    double pt_start;
    int link_type;

    /* Opt-in AF_PACKET TX ring (Linux only; selected with MASSCAN_TXRING=1,
     * unused/NULL elsewhere or on failure, in which case transmit falls
     * back to the sendmmsg batch then libpcap) */
    void *tx_ring;          /* mmap'ed ring base, or NULL */
    void *tx_ring_frames;   /* same as tx_ring, kept for clarity */
    int tx_fd;              /* AF_PACKET socket, -1 if none */
    int tx_ifindex;         /* bind ifindex for ring submit (sendto) */
    unsigned short tx_protocol; /* bind protocol, host order (ETH_P_*) */
    unsigned tx_frame_idx;  /* next frame to fill */
    unsigned tx_frame_nr;   /* number of frames in ring */
    unsigned tx_queued;     /* frames in SEND_REQUEST state */
    unsigned tx_submit_fails; /* consecutive submit failures (auto-fallback) */

    /* Linux AF_PACKET sendmmsg TX batch. Default transmit path; also used
     * when an opted-in TX ring is unavailable or fails. If batching fails
     * repeatedly, transmit falls back to libpcap. */
    struct txbatch *tx_batch; /* portable batch queue, or NULL */
    void *tx_batch_iov;       /* struct iovec[tx_batch slots] */
    void *tx_batch_msgs;      /* struct mmsghdr[tx_batch slots] */
    int tx_batch_fd;          /* sendmmsg socket, -1 if none */
    char tx_ifname[64];       /* interface name for runtime ring fallback */

    /* TX loss-audit counters (counters only; zero-initialized by the
     * CALLOC in rawsock_init_adapter()). Read once at exit in main.c. */
    uint64_t tx_fallback_pkts;        /* packets sent/attempted via libpcap fallback */
    uint64_t tx_fallback_failed;      /* fallback sendpacket attempts that failed */
    uint64_t txbatch_fallback_events; /* TXBATCH_EVENT_FALLBACK notifications */
    uint64_t txbatch_disabled_events; /* TXBATCH_EVENT_DISABLED notifications */
};


/**
 * Retrieve the datalink type of the adapter
 *
 *  1 = Ethernet
 * 12 = Raw IP (no datalink)
 */
int
stack_if_datalink(struct Adapter *adapter);

#endif
