#ifndef RAWSOCK_ADAPTER_H
#define RAWSOCK_ADAPTER_H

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

    /* AF_PACKET TX ring (Linux only; unused/NULL elsewhere or on failure,
     * in which case transmit falls back to libpcap pcap_sendpacket) */
    void *tx_ring;          /* mmap'ed ring base, or NULL */
    void *tx_ring_frames;   /* same as tx_ring, kept for clarity */
    int tx_fd;              /* AF_PACKET socket, -1 if none */
    int tx_ifindex;         /* bind ifindex for ring submit (sendto) */
    unsigned short tx_protocol; /* bind protocol, host order (ETH_P_*) */
    unsigned tx_frame_idx;  /* next frame to fill */
    unsigned tx_frame_nr;   /* number of frames in ring */
    unsigned tx_queued;     /* frames in SEND_REQUEST state */
    unsigned tx_submit_fails; /* consecutive submit failures (auto-fallback) */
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
