/*
    portable interface to "raw sockets"

    This uses both "libpcap" on systems, but on Linux, we try to use the
    basic raw sockets, bypassing libpcap for better performance.
*/
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* sendmmsg(), struct mmsghdr */
#endif

#include "rawsock.h"
#include "txbatch.h"
#include "templ-pkt.h"
#include "util-logger.h"
#include "main-ptrace.h"
#include "util-safefunc.h"
#include "stub-pcap.h"
#include "stub-pfring.h"
#include "pixie-timer.h"
#include "main-globals.h"
#include "proto-preprocess.h"
#include "stack-arpv4.h"
#include "stack-ndpv6.h"

#include "unusedparm.h"
#include "util-malloc.h"
#include <assert.h>
#include <ctype.h>

static int is_pcap_file = 0;

#ifdef WIN32
#include <winsock.h>
#include <iphlpapi.h>

#if defined(_MSC_VER)
#pragma comment(lib, "IPHLPAPI.lib")
#endif

#elif defined(__GNUC__)
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <net/if.h>
#include <arpa/inet.h>

#if defined(__linux__)
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#endif

#else
#endif

#include "rawsock-adapter.h"

#define SENDQ_SIZE 65536 * 8


struct AdapterNames
{
    char *easy_name;
    char *hard_name;
};

struct AdapterNames adapter_names[64];
unsigned adapter_name_count = 0;

/***************************************************************************
 ***************************************************************************/
#ifdef WIN32
int pcap_setdirection(pcap_t *pcap, pcap_direction_t direction)
{
    static int (*real_setdirection)(pcap_t *, pcap_direction_t) = 0;

    if (real_setdirection == 0) {
        void* h = LoadLibraryA("wpcap.dll");
        if (h == NULL) {
            fprintf(stderr, "couldn't load wpcap.dll: %u\n", 
                                (unsigned)GetLastError());
            return -1;
        }

        real_setdirection = (int (*)(pcap_t*,pcap_direction_t))
                            GetProcAddress(h, "pcap_setdirection");
        if (real_setdirection == 0) {
            fprintf(stderr, "couldn't find pcap_setdirection(): %u\n", 
                                (unsigned)GetLastError());
            return -1;
        }
    }

    return real_setdirection(pcap, direction);
}
#endif

/***************************************************************************
 ***************************************************************************/
void
rawsock_init(void)
{
#ifdef WIN32
    /* Declare and initialize variables */

// It is possible for an adapter to have multiple
// IPv4 addresses, gateways, and secondary WINS servers
// assigned to the adapter.
//
// Note that this sample code only prints out the
// first entry for the IP address/mask, and gateway, and
// the primary and secondary WINS server for each adapter.

    PIP_ADAPTER_INFO pAdapterInfo;
    PIP_ADAPTER_INFO pAdapter = NULL;
    DWORD dwRetVal = 0;
    UINT i;

/* variables used to print DHCP time info */
    //struct tm newtime;
    //char buffer[32];

    ULONG ulOutBufLen = sizeof (IP_ADAPTER_INFO);
    pAdapterInfo = (IP_ADAPTER_INFO *) malloc(sizeof (IP_ADAPTER_INFO));
    if (pAdapterInfo == NULL) {
        printf("Error allocating memory needed to call GetAdaptersinfo\n");
        return;
    }
// Make an initial call to GetAdaptersInfo to get
// the necessary size into the ulOutBufLen variable
    if (GetAdaptersInfo(pAdapterInfo, &ulOutBufLen) == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO *) malloc(ulOutBufLen);
        if (pAdapterInfo == NULL) {
            printf("Error allocating memory needed to call GetAdaptersinfo\n");
            return;
        }
    }

    if ((dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen)) == NO_ERROR) {
        for (pAdapter = pAdapterInfo; pAdapter; pAdapter = pAdapter->Next) {
            if (pAdapter->Type != MIB_IF_TYPE_ETHERNET)
                continue;

            //printf("\tComboIndex: \t%d\n", pAdapter->ComboIndex);
            //printf("\tAdapter Name: \t%s\n", pAdapter->AdapterName);
            {
                size_t name_len = strlen(pAdapter->AdapterName) + 12 + 1;
                char *name = (char*)malloc(name_len);
                size_t addr_len = pAdapter->AddressLength * 3 + 1;
                char *addr = (char*)malloc(addr_len);

                if (name == NULL || addr == NULL)
                    exit(1);

                snprintf(name, name_len, "\\Device\\NPF_%s", pAdapter->AdapterName);

                //printf("\tAdapter Desc: \t%s\n", pAdapter->Description);
                //printf("\tAdapter Addr: \t");
                for (i = 0; i < pAdapter->AddressLength; i++) {
                    if (i == (pAdapter->AddressLength - 1))
                        snprintf(addr+i*3, addr_len-i*3, "%.2X", pAdapter->Address[i]);
                    else
                        snprintf(addr+i*3, addr_len-i*3, "%.2X-", pAdapter->Address[i]);
                }
                //printf("%s  ->  %s\n", addr, name);
                adapter_names[adapter_name_count].easy_name = addr;
                adapter_names[adapter_name_count].hard_name = name;
                adapter_name_count++;
            }

            //printf("\tIndex: \t%d\n", pAdapter->Index);

            {
                size_t name_len = strlen(pAdapter->AdapterName) + 12 + 1;
                char *name = (char*)malloc(name_len);
                size_t addr_len = strlen(pAdapter->IpAddressList.IpAddress.String) + 1;
                char *addr = (char*)malloc(addr_len);
                if (name == NULL || addr == NULL)
                    exit(1);
                snprintf(name, name_len, "\\Device\\NPF_%s", pAdapter->AdapterName);
                snprintf(addr, addr_len, "%s", pAdapter->IpAddressList.IpAddress.String);
                //printf("%s  ->  %s\n", addr, name);
                adapter_names[adapter_name_count].easy_name = addr;
                adapter_names[adapter_name_count].hard_name = name;
                adapter_name_count++;
            }

        }
    } else {
        printf("GetAdaptersInfo failed with error: %u\n", 
                                                    (unsigned)dwRetVal);

    }
    if (pAdapterInfo)
        free(pAdapterInfo);
#else
    PFRING_init();
#endif
    return;
}

/***************************************************************************
  * This function prints to the command line a list of all the network
  * interfaces/devices.
 ***************************************************************************/
void
rawsock_list_adapters(void)
{
    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
    
    if (PCAP.findalldevs(&alldevs, errbuf) != -1) {
        int i;
        const pcap_if_t *d;
        i=0;
        
        if (alldevs == NULL) {
            fprintf(stderr, "ERR:libpcap: no adapters found, are you sure you are root?\n");
        }
        /* Print the list */
        for(d=alldevs; d; d=PCAP.dev_next(d)) {
            fprintf(stderr, " %d  %s \t", i++, PCAP.dev_name(d));
            if (PCAP.dev_description(d))
                fprintf(stderr, "(%s)\n", PCAP.dev_description(d));
            else
                fprintf(stderr, "(No description available)\n");
        }
        fprintf(stderr,"\n");
        PCAP.freealldevs(alldevs);
    } else {
        fprintf(stderr, "%s\n", errbuf);
    }
}

/***************************************************************************
 ***************************************************************************/
static const char *
adapter_from_index(unsigned index)
{
    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
    int x;

    x = PCAP.findalldevs(&alldevs, errbuf);
    if (x != -1) {
        const pcap_if_t *d;

        if (alldevs == NULL) {
            fprintf(stderr, "ERR:libpcap: no adapters found, are you sure you are root?\n");
        }
        /* Print the list */
        for(d=alldevs; d; d=PCAP.dev_next(d)) {
            if (index-- == 0)
                return PCAP.dev_name(d);
        }
        return 0;
    } else {
        return 0;
    }
}

/***************************************************************************
 * AF_PACKET sendmmsg TX BATCH (Linux)
 *
 * Default Linux transmit path for Ethernet adapters; also used when the
 * opt-in mmap TX ring is disabled, unavailable, or fails at runtime. This
 * is the NORMAL kernel packet-send path, not PACKET_TX_RING: prepared
 * Ethernet frames are copied into a bounded batch and handed to
 * sendmmsg() in one syscall on a TX-only packet socket (it receives
 * nothing).
 * Unlike the TX ring, a failed/partial send is reported to userspace, so
 * the batch can retry the unsent suffix and then pass it to libpcap.
 * No packet is discarded by this path.
 *
 * The batching/partial-send policy lives in platform-neutral txbatch.c
 * and is unit-tested directly; this file only supplies the Linux socket,
 * sendmmsg() and libpcap fallback callbacks. Single-producer: masscan's
 * TX thread owns this adapter; RX-thread packets are queued to it.
 * Set MASSCAN_NO_TXBATCH=1 to disable this path completely.
 * Set MASSCAN_TXRING=1 to prefer the mmap TX ring instead; the ring can
 * also be skipped with MASSCAN_NO_TXRING=1.
 * Optional: MASSCAN_TXBATCH_QDISC_BYPASS=1 requests PACKET_QDISC_BYPASS.
 ***************************************************************************/
#if defined(__linux__)
#define TXBATCH_PACKET_COUNT 256
#define TXBATCH_PACKET_SIZE 2048

static int
rawsock_txbatch_send_packets(
    void *v_adapter,
    const struct txbatch_packet *packets,
    unsigned count,
    int *error)
{
    struct Adapter *adapter = (struct Adapter *)v_adapter;
    struct iovec *iov = (struct iovec *)adapter->tx_batch_iov;
    struct mmsghdr *msgs = (struct mmsghdr *)adapter->tx_batch_msgs;
    struct sockaddr_ll dst;
    unsigned i;
    int n;

    if (adapter->tx_batch_fd < 0) {
        if (error != NULL)
            *error = EBADF;
        return -1;
    }

    memset(&dst, 0, sizeof(dst));
    dst.sll_family = AF_PACKET;
    dst.sll_protocol = htons(adapter->tx_protocol);
    dst.sll_ifindex = adapter->tx_ifindex;

    for (i = 0; i < count; i++) {
        iov[i].iov_base = (void *)packets[i].data;
        iov[i].iov_len = packets[i].length;
        memset(&msgs[i].msg_hdr, 0, sizeof(msgs[i].msg_hdr));
        msgs[i].msg_hdr.msg_name = &dst;
        msgs[i].msg_hdr.msg_namelen = sizeof(dst);
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_len = 0;
    }

    n = (int)sendmmsg(adapter->tx_batch_fd, msgs, count, 0);
    if (n < 0) {
        if (error != NULL)
            *error = errno;
        return -1;
    }
    return n;
}

static void
rawsock_txbatch_fallback(
    void *v_adapter,
    const unsigned char *data,
    unsigned length)
{
    struct Adapter *adapter = (struct Adapter *)v_adapter;

    /* Count the attempt. A NULL pcap handle counts as a failure too:
     * the packet was definitely not sent. */
    adapter->tx_fallback_pkts++;
    if (adapter->pcap != NULL) {
        if (PCAP.sendpacket(adapter->pcap, data, (int)length) != 0)
            adapter->tx_fallback_failed++;
    } else {
        adapter->tx_fallback_failed++;
    }
}

static void
rawsock_txbatch_notify(
    void *v_adapter,
    int event,
    unsigned sent,
    unsigned total,
    int error)
{
    struct Adapter *adapter = (struct Adapter *)v_adapter;

    if (event == TXBATCH_EVENT_FALLBACK) {
        adapter->txbatch_fallback_events++;
        LOG(0, "[-] if(%s): AF_PACKET sendmmsg accepted %u/%u packets: %s; sending the unsent packets via libpcap TX\n",
            adapter->tx_ifname, sent, total, strerror(error));
    } else if (event == TXBATCH_EVENT_DISABLED) {
        adapter->txbatch_disabled_events++;
        LOG(0, "[-] if(%s): AF_PACKET sendmmsg TX disabled after repeated failures; using libpcap TX\n",
            adapter->tx_ifname);
    }
}

static void
rawsock_txbatch_close(struct Adapter *adapter)
{
    if (adapter->tx_batch != NULL) {
        /* Never discard packets still queued during an orderly close. */
        if (!txbatch_is_disabled(adapter->tx_batch)
                && txbatch_pending(adapter->tx_batch) > 0)
            (void)txbatch_flush(adapter->tx_batch);
        txbatch_destroy(adapter->tx_batch);
        adapter->tx_batch = NULL;
    }
    if (adapter->tx_batch_fd >= 0) {
        close(adapter->tx_batch_fd);
        adapter->tx_batch_fd = -1;
    }
    free(adapter->tx_batch_iov);
    adapter->tx_batch_iov = NULL;
    free(adapter->tx_batch_msgs);
    adapter->tx_batch_msgs = NULL;
}

static int
rawsock_txbatch_open(struct Adapter *adapter, const char *ifname)
{
    int fd;
    const int protocol = ETH_P_ALL;
    unsigned ifindex;
    struct iovec *iov = NULL;
    struct mmsghdr *msgs = NULL;
    int qdisc_bypass = 0;

    if (adapter == NULL)
        return 0;
    if (adapter->tx_batch != NULL)
        return 1;
    if (ifname == NULL || ifname[0] == '\0')
        return 0;
    /* masscan builds complete Ethernet frames for this path. Do not try to
     * reinterpret them for tunnels/loopback/raw-IP link types; libpcap
     * already knows the correct framing there. */
    if (adapter->link_type != 1) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX supports Ethernet only (link type %d); trying fallback TX\n",
            ifname, adapter->link_type);
        return 0;
    }
    if (getenv("MASSCAN_NO_TXBATCH") != NULL) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX disabled by MASSCAN_NO_TXBATCH\n", ifname);
        return 0;
    }

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX: no ifindex, trying fallback TX\n", ifname);
        return 0;
    }

    /* Protocol 0 makes this a TX-only packet socket: it receives no copies
     * of outgoing probes or incoming replies. Each sendmmsg() message
     * carries its own sockaddr_ll with the protocol and ifindex, so no
     * bind() is needed and the interface is selected per message. */
    fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX: socket() failed: %s, trying fallback TX\n",
            ifname, strerror(errno));
        return 0;
    }

    /* Off by default: PACKET_QDISC_BYPASS is an opt-in performance knob
     * until it has been A/B tested on the target kernel/NIC. */
    if (getenv("MASSCAN_TXBATCH_QDISC_BYPASS") != NULL) {
        int one = 1;
        if (setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS,
                       &one, sizeof(one)) == 0) {
            qdisc_bypass = 1;
        } else {
            LOG(1, "[-] if(%s): PACKET_QDISC_BYPASS failed: %s (continuing without bypass)\n",
                ifname, strerror(errno));
        }
    }

    iov = (struct iovec *)calloc(TXBATCH_PACKET_COUNT, sizeof(*iov));
    msgs = (struct mmsghdr *)calloc(TXBATCH_PACKET_COUNT, sizeof(*msgs));
    if (iov == NULL || msgs == NULL) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX: allocation failed, trying fallback TX\n",
            ifname);
        free(iov);
        free(msgs);
        close(fd);
        return 0;
    }

    adapter->tx_batch = txbatch_create(
        TXBATCH_PACKET_COUNT, TXBATCH_PACKET_SIZE,
        rawsock_txbatch_send_packets,
        rawsock_txbatch_fallback,
        rawsock_txbatch_notify,
        adapter);
    if (adapter->tx_batch == NULL) {
        LOG(1, "[-] if(%s): AF_PACKET sendmmsg TX: batch allocation failed, trying fallback TX\n",
            ifname);
        free(iov);
        free(msgs);
        close(fd);
        return 0;
    }

    adapter->tx_batch_iov = iov;
    adapter->tx_batch_msgs = msgs;
    adapter->tx_batch_fd = fd;
    adapter->tx_ifindex = (int)ifindex;
    adapter->tx_protocol = (unsigned short)protocol;

    LOG(1, "[+] if(%s): AF_PACKET sendmmsg TX active (%u packets x %u bytes, qdisc bypass %s)\n",
        ifname, TXBATCH_PACKET_COUNT, TXBATCH_PACKET_SIZE,
        qdisc_bypass ? "on" : "off");
    return 1;
}

/* Return 1 if the batch accepted responsibility for this packet, 0 to let
 * the caller send it via libpcap (oversize/zero length or batch disabled). */
static int
rawsock_txbatch_send(
    struct Adapter *adapter,
    const unsigned char *packet,
    unsigned length,
    unsigned flush)
{
    int handled;

    if (adapter->tx_batch == NULL)
        return 0;

    handled = txbatch_enqueue(adapter->tx_batch, packet, length, flush);
    if (txbatch_is_disabled(adapter->tx_batch))
        rawsock_txbatch_close(adapter);
    return handled;
}

static void
rawsock_txbatch_flush_pending(struct Adapter *adapter)
{
    if (adapter->tx_batch == NULL)
        return;
    (void)txbatch_flush(adapter->tx_batch);
    if (txbatch_is_disabled(adapter->tx_batch))
        rawsock_txbatch_close(adapter);
}

/* Probe builders can write the finished frame straight into a batch slot.
 * This removes their temporary stack buffer and the enqueue memcpy. It is
 * used only when the batch is the active transmit path; every other path
 * (TX ring, libpcap, PF_RING, Windows sendq, offline) keeps the existing
 * temporary-buffer flow. If reserving flushes a full batch that then gets
 * disabled, close the batch now so the caller's normal fallback path sees
 * the same state as rawsock_txbatch_send(). */
static unsigned char *
rawsock_txbatch_direct_begin(struct Adapter *adapter, unsigned *capacity)
{
    unsigned char *slot;

    if (adapter == NULL || adapter->tx_batch == NULL)
        return NULL;
    if (adapter->tx_ring != NULL)
        return NULL;
    if (adapter->ring != NULL || adapter->sendq != NULL)
        return NULL;

    slot = txbatch_reserve(adapter->tx_batch, capacity);
    if (slot == NULL && txbatch_is_disabled(adapter->tx_batch))
        rawsock_txbatch_close(adapter);
    return slot;
}

static int
rawsock_txbatch_direct_commit(
    struct Adapter *adapter, unsigned length, unsigned flush)
{
    int handled;

    handled = txbatch_commit(adapter->tx_batch, length, flush);
    if (txbatch_is_disabled(adapter->tx_batch))
        rawsock_txbatch_close(adapter);
    return handled;
}
#endif /* __linux__ */

/***************************************************************************
 * AF_PACKET TX RING (Linux)
 *
 * Bypasses the per-packet sendto() syscall in libpcap's pcap_sendpacket()
 * by filling frames in a mmap'ed kernel TX ring and submitting whole
 * batches with a single send(). Transmit is single-threaded in masscan
 * (the TX thread; RX-thread packets are queued through it), matching the
 * ring's single-producer design.
 *
 * Opt-in with MASSCAN_TXRING=1; the default transmit path is the AF_PACKET
 * sendmmsg batch. Any failure during setup or at runtime leaves the ring
 * disabled and transmit falls back to sendmmsg (or libpcap if that cannot
 * be opened). Set MASSCAN_NO_TXRING=1 to disable the ring outright.
 ***************************************************************************/
#if defined(__linux__)
#define TXRING_FRAME_SIZE 2048
#define TXRING_FRAME_COUNT 16384 /* 32 MiB ring */

static void
rawsock_txring_release(struct Adapter *adapter)
{
    if (adapter->tx_ring != NULL) {
        munmap(adapter->tx_ring,
               (size_t)TXRING_FRAME_SIZE * TXRING_FRAME_COUNT);
        adapter->tx_ring = NULL;
    }
    adapter->tx_ring_frames = NULL;
    if (adapter->tx_fd >= 0) {
        close(adapter->tx_fd);
        adapter->tx_fd = -1;
    }
    adapter->tx_queued = 0;
    adapter->tx_frame_idx = 0;
    adapter->tx_frame_nr = 0;
    adapter->tx_submit_fails = 0;
}

static int
rawsock_txring_submit(struct Adapter *adapter)
{
    /* A zero-length send on an AF_PACKET TX socket submits all frames
     * currently marked TP_STATUS_SEND_REQUEST. */
    ssize_t r;
    if (adapter->tx_fd < 0)
        return 0;
    {
        struct sockaddr_ll dst;
        memset(&dst, 0, sizeof(dst));
        dst.sll_family = AF_PACKET;
        dst.sll_protocol = htons(adapter->tx_protocol);
        dst.sll_ifindex = adapter->tx_ifindex;
        r = sendto(adapter->tx_fd, NULL, 0, 0,
                   (struct sockaddr*)&dst, sizeof(dst));
    }
    if (r < 0) {
        adapter->tx_submit_fails++;
        if (adapter->tx_submit_fails == 1) {
            LOG(0, "[-] if: AF_PACKET TX ring submit failed: %s\n", strerror(errno));
        }
        if (adapter->tx_submit_fails >= 3) {
            /* Ring is not accepting packets on this kernel/NIC combo:
             * disable it and switch to the normal AF_PACKET sendmmsg path
             * (or libpcap if that cannot be opened). */
            LOG(1, "[-] if: AF_PACKET TX ring disabled (repeated submit failures); switching to fallback TX\n");
            rawsock_txring_release(adapter);
            if (!rawsock_txbatch_open(adapter, adapter->tx_ifname))
                LOG(1, "[-] if: AF_PACKET TX ring disabled; using libpcap TX\n");
            return 0;
        }
        return 0;
    }
    adapter->tx_submit_fails = 0;
    adapter->tx_queued = 0;
    return 0;
}

static int
rawsock_txring_open(struct Adapter *adapter, const char *ifname)
{
    int fd;
    unsigned ifindex;
    struct sockaddr_ll sll;
    struct tpacket_req req;
    void *ring;
    int one = 1;
    int is_ethernet = (adapter->link_type == 1);

    if (getenv("MASSCAN_NO_TXRING") != NULL) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring disabled by MASSCAN_NO_TXRING\n", ifname);
        return 0;
    }

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring: no ifindex, trying fallback TX\n", ifname);
        return 0;
    }

    fd = socket(AF_PACKET,
                is_ethernet ? SOCK_RAW : SOCK_DGRAM,
                htons(is_ethernet ? ETH_P_ALL : ETH_P_IP));
    if (fd < 0) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring: socket() failed: %s, trying fallback TX\n",
            ifname, strerror(errno));
        return 0;
    }

    /* Follow the canonical order (libpcap / kernel selftests):
     * VERSION -> TX_RING -> mmap -> bind. Binding before creating the
     * ring left some kernels silently dropping TX-ring frames. */
    /* Explicitly select the V2 ring interface before creating the ring;
     * do not rely on the kernel default frame-header layout. */
    {
        int version = TPACKET_V2;
        if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) != 0) {
            LOG(1, "[-] if(%s): AF_PACKET TX ring: PACKET_VERSION V2 failed: %s, trying fallback TX\n",
                ifname, strerror(errno));
            close(fd);
            return 0;
        }
    }

    memset(&req, 0, sizeof(req));
    req.tp_block_size = TXRING_FRAME_SIZE * TXRING_FRAME_COUNT;
    req.tp_block_nr = 1;
    req.tp_frame_size = TXRING_FRAME_SIZE;
    req.tp_frame_nr = TXRING_FRAME_COUNT;
    if (setsockopt(fd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req)) != 0) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring: PACKET_TX_RING failed: %s, trying fallback TX\n",
            ifname, strerror(errno));
        close(fd);
        return 0;
    }

    ring = mmap(NULL, req.tp_block_size, PROT_READ | PROT_WRITE,
                MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring: mmap() failed: %s, trying fallback TX\n",
            ifname, strerror(errno));
        close(fd);
        return 0;
    }

    /* Bind last, after the ring exists (canonical order). */
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(is_ethernet ? ETH_P_ALL : ETH_P_IP);
    sll.sll_ifindex = (int)ifindex;
    sll.sll_pkttype = PACKET_HOST;
    if (is_ethernet)
        sll.sll_hatype = htons(1); /* ARPHRD_ETHER */
    if (bind(fd, (struct sockaddr*)&sll, sizeof(sll)) != 0) {
        LOG(1, "[-] if(%s): AF_PACKET TX ring: bind() failed: %s, trying fallback TX\n",
            ifname, strerror(errno));
        munmap(ring, req.tp_block_size);
        close(fd);
        return 0;
    }

    /* Bypass the generic qdisc: frames go straight to the driver
     * (important on virtio, where qdisc lock contention caps pps). */
    setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));

    adapter->tx_ring = ring;
    adapter->tx_ring_frames = ring;
    adapter->tx_fd = fd;
    adapter->tx_ifindex = (int)ifindex;
    adapter->tx_protocol = is_ethernet ? ETH_P_ALL : ETH_P_IP; /* host order; htons() at use */
    adapter->tx_frame_idx = 0;
    adapter->tx_frame_nr = TXRING_FRAME_COUNT;
    adapter->tx_queued = 0;

    LOG(1, "[+] if(%s): AF_PACKET TX ring active (%u frames x %u bytes)\n",
        ifname, TXRING_FRAME_COUNT, TXRING_FRAME_SIZE);
    return 1;
}

/* Returns 1 if the packet was placed in the ring, 0 to fall back to
 * libpcap for this packet (oversize or ring wedged). */
static int
rawsock_txring_send(struct Adapter *adapter,
                    const unsigned char *packet,
                    unsigned length,
                    unsigned flush)
{
    unsigned char *frame;
    struct tpacket2_hdr *hdr;
    int tries;

    if (adapter->tx_ring == NULL)
        return 0;
    if (length > TXRING_FRAME_SIZE - TPACKET2_HDRLEN)
        return 0; /* oversize: let libpcap handle it */

    frame = (unsigned char*)adapter->tx_ring
          + (size_t)adapter->tx_frame_idx * TXRING_FRAME_SIZE;
    hdr = (struct tpacket2_hdr*)frame;

    if (hdr->tp_status != TP_STATUS_AVAILABLE) {
        /* Wait for the kernel to reclaim a frame. */
        struct pollfd pfd;
        pfd.fd = adapter->tx_fd;
        pfd.events = POLLOUT;
        for (tries = 0; tries < 100; tries++) {
            if (hdr->tp_status == TP_STATUS_AVAILABLE)
                break;
            rawsock_txring_submit(adapter);
            /* A submit failure may have disabled and unmapped the ring.
             * Do not touch hdr/poll the old fd after that: fall back for
             * this packet through the normal sendmmsg/libpcap path. */
            if (adapter->tx_ring == NULL)
                return 0;
            pfd.fd = adapter->tx_fd;
            pfd.revents = 0;
            poll(&pfd, 1, 10);
        }
        if (hdr->tp_status != TP_STATUS_AVAILABLE)
            return 0; /* wedged: fall back for this packet */
    }

    memcpy(frame + TPACKET2_HDRLEN, packet, length);
    hdr->tp_len = length;
    /* Release barrier: packet bytes + length must be visible to the
     * kernel before the SEND_REQUEST flag (shared mmap memory). */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    hdr->tp_status = TP_STATUS_SEND_REQUEST;

    adapter->tx_frame_idx++;
    if (adapter->tx_frame_idx >= adapter->tx_frame_nr)
        adapter->tx_frame_idx = 0;
    adapter->tx_queued++;

    if (flush || adapter->tx_queued >= 256) {
        rawsock_txring_submit(adapter);
        /* The submit failure may have disabled/released the ring and
         * opened the sendmmsg batch. Let the caller hand this trigger
         * packet to the new fallback instead of dropping it. */
        if (adapter->tx_ring == NULL)
            return 0;
    }

    return 1;
}

/* Disable the TX ring at runtime (used when the kernel silently drops
 * ring frames: submit succeeds but nothing reaches the wire, so ARP
 * times out). Returns 1 if a ring was active and is now disabled;
 * transmit transparently falls back to sendmmsg/libpcap from here on. */
int
rawsock_disable_txring(struct Adapter *adapter)
{
    if (adapter == NULL || adapter->tx_ring == NULL)
        return 0;

    /* Stop the broken ring and immediately try the normal AF_PACKET
     * sendmmsg path. If batch setup fails, transmit still falls back to
     * libpcap. This is used by the ARP-timeout self-heal. */
    rawsock_txring_release(adapter);
    (void)rawsock_txbatch_open(adapter, adapter->tx_ifname);
    return 1;
}
#endif /* __linux__ */

#if !defined(__linux__)
int
rawsock_disable_txring(struct Adapter *adapter)
{
    (void)adapter;
    return 0;
}
#endif

/***************************************************************************
 * Some methods of transmit queue multiple packets in a buffer then
 * send all queued packets at once. At the end of a scan, we might have
 * some pending packets that haven't been transmitted yet. Therefore,
 * we'll have to flush them.
 ***************************************************************************/
void
rawsock_flush(struct Adapter *adapter)
{
#if defined(__linux__)
    if (adapter->tx_ring != NULL)
        rawsock_txring_submit(adapter);
    if (adapter->tx_batch != NULL)
        rawsock_txbatch_flush_pending(adapter);
#endif
    if (adapter->sendq) {
        PCAP.sendqueue_transmit(adapter->pcap, adapter->sendq, 0);

        /* Dude, I totally forget why this step is necessary. I vaguely
         * remember there's a good reason for it though */
        PCAP.sendqueue_destroy(adapter->sendq);
        adapter->sendq =  PCAP.sendqueue_alloc(SENDQ_SIZE);
    }

}

/***************************************************************************
 * wrapper for libpcap's sendpacket
 *
 * PORTABILITY: WINDOWS and PF_RING
 * For performance, Windows and PF_RING can queue up multiple packets, then
 * transmit them all in a chunk. If we stop and wait for a bit, we need
 * to flush the queue to force packets to be transmitted immediately.
 ***************************************************************************/
int
rawsock_send_packet(
    struct Adapter *adapter,
    const unsigned char *packet,
    unsigned length,
    unsigned flush)
{

    /* Why: this happens in "offline mode", when we are benchmarking the
     * core algorithms without sending packets. */
    if (adapter == 0)
        return 0;

    /* Print --packet-trace if debugging */
    if (adapter->is_packet_trace) {
        packet_trace(stdout, adapter->pt_start, packet, length, 1);
    }

    /* PF_RING */
    if (adapter->ring) {
        int err = PF_RING_ERROR_NO_TX_SLOT_AVAILABLE;

        while (err == PF_RING_ERROR_NO_TX_SLOT_AVAILABLE) {
            err = PFRING.send(adapter->ring, packet, length, (unsigned char)flush);
        }
        if (err < 0)
            LOG(1, "pfring:xmit: ERROR %d\n", err);
        return err;
    }

    /* WINDOWS PCAP */
    if (adapter->sendq) {
        int err;
        struct pcap_pkthdr hdr;
        hdr.len = length;
        hdr.caplen = length;

        err = PCAP.sendqueue_queue(adapter->sendq, &hdr, packet);
        if (err) {
            rawsock_flush(adapter);
            PCAP.sendqueue_queue(adapter->sendq, &hdr, packet);
        }

        if (flush) {
            rawsock_flush(adapter);
        }

        return 0;
    }

    /* AF_PACKET TX RING (Linux): batched, no per-packet syscall */
#if defined(__linux__)
    if (adapter->tx_ring != NULL) {
        if (rawsock_txring_send(adapter, packet, length, flush) > 0)
            return 0;
        /* oversize/wedged packet: fall through to libpcap for this one */
    }

    /* AF_PACKET sendmmsg batch: default Linux TX path, also used when an
     * opted-in TX ring is unavailable/disabled. Partial sends are retried
     * by txbatch; if a packet cannot be handled here, fall through to
     * libpcap. */
    if (adapter->tx_batch != NULL) {
        if (rawsock_txbatch_send(adapter, packet, length, flush) > 0)
            return 0;
    }
#endif

    /* LIBPCAP */
    if (adapter->pcap)
        return PCAP.sendpacket(adapter->pcap, packet, length);

    return 0;
}


/***************************************************************************
 ***************************************************************************/
int rawsock_recv_packet(
    struct Adapter *adapter,
    unsigned *length,
    unsigned *secs,
    unsigned *usecs,
    const unsigned char **packet)
{
    
    if (adapter->ring) {
        /* This is for doing libpfring instead of libpcap */
        struct pfring_pkthdr hdr;
        int err;

        again:
        err = PFRING.recv(adapter->ring,
                        (unsigned char**)packet,
                        0,  /* zero-copy */
                        &hdr,
                        0   /* return immediately */
                        );
        if (err == PF_RING_ERROR_NO_PKT_AVAILABLE || hdr.caplen == 0) {
            PFRING.poll(adapter->ring, 1);
            if (is_tx_done)
                return 1;
            goto again;
        }
        if (err)
            return 1;

        *length = hdr.caplen;
        *secs = (unsigned)hdr.ts.tv_sec;
        *usecs = (unsigned)hdr.ts.tv_usec;

    } else if (adapter->pcap) {
        struct pcap_pkthdr hdr;

        *packet = PCAP.next(adapter->pcap, &hdr);

        if (*packet == NULL) {
            if (is_pcap_file) {
                //pixie_time_set_offset(10*100000);
                is_tx_done = 1;
                is_rx_done = 1;
            }
            return 1;
        }

        *length = hdr.caplen;
        *secs = (unsigned)hdr.ts.tv_sec;
        *usecs = (unsigned)hdr.ts.tv_usec;
    }


    return 0;
}


/***************************************************************************
 * Sends the TCP SYN probe packet.
 *
 * Step 1: format the packet
 * Step 2: send it in a portable manner
 ***************************************************************************/
void
rawsock_send_probe_ipv4(
    struct Adapter *adapter,
    ipv4address ip_them, unsigned port_them,
    ipv4address ip_me, unsigned port_me,
    unsigned seqno, unsigned flush,
    struct TemplateSet *tmplset)
{
    unsigned char px[2048];
    unsigned capacity = 0;
    unsigned char *slot;
    size_t packet_length;

#if defined(__linux__)
    /* Hot path: build the frame directly in the sendmmsg batch slot. */
    slot = rawsock_txbatch_direct_begin(adapter, &capacity);
    if (slot != NULL) {
        template_set_target_ipv4(tmplset, ip_them, port_them, ip_me, port_me,
            seqno, slot, capacity, &packet_length);
        if (packet_length > 0 && packet_length <= capacity) {
            if (adapter->is_packet_trace)
                packet_trace(stdout, adapter->pt_start,
                             slot, (unsigned)packet_length, 1);
            if (rawsock_txbatch_direct_commit(
                    adapter, (unsigned)packet_length, flush))
                return;
        } else {
            txbatch_cancel(adapter->tx_batch);
        }
        /* Commit refused the length or the batch became unusable: rebuild
         * through the ordinary path so packet-trace/fallback stay exact. */
    }
#else
    (void)capacity;
    (void)slot;
#endif

    /*
     * Construct the destination packet
     */
    template_set_target_ipv4(tmplset, ip_them, port_them, ip_me, port_me, seqno,
        px, sizeof(px), &packet_length);
    
    /*
     * Send it
     */
    rawsock_send_packet(adapter, px, (unsigned)packet_length, flush);
}

void
rawsock_send_probe_ipv6(
    struct Adapter *adapter,
    ipv6address ip_them, unsigned port_them,
    ipv6address ip_me, unsigned port_me,
    unsigned seqno, unsigned flush,
    struct TemplateSet *tmplset)
{
    unsigned char px[2048];
    unsigned capacity = 0;
    unsigned char *slot;
    size_t packet_length;

#if defined(__linux__)
    slot = rawsock_txbatch_direct_begin(adapter, &capacity);
    if (slot != NULL) {
        template_set_target_ipv6(tmplset, ip_them, port_them, ip_me, port_me,
            seqno, slot, capacity, &packet_length);
        if (packet_length > 0 && packet_length <= capacity) {
            if (adapter->is_packet_trace)
                packet_trace(stdout, adapter->pt_start,
                             slot, (unsigned)packet_length, 1);
            if (rawsock_txbatch_direct_commit(
                    adapter, (unsigned)packet_length, flush))
                return;
        } else {
            txbatch_cancel(adapter->tx_batch);
        }
    }
#else
    (void)capacity;
    (void)slot;
#endif

    /*
     * Construct the destination packet
     */
    template_set_target_ipv6(tmplset, ip_them, port_them, ip_me, port_me, seqno,
        px, sizeof(px), &packet_length);
    
    /*
     * Send it
     */
    rawsock_send_packet(adapter, px, (unsigned)packet_length, flush);
}

/***************************************************************************
 * Used on Windows: network adapters have horrible names, so therefore we
 * use numeric indexes instead. You can which adapter you are looking for
 * by typing "--iflist" as an option.
 ***************************************************************************/
static int
is_numeric_index(const char *ifname)
{
    int result = 1;
    int i;

    /* empty strings aren't numbers */
    if (ifname[0] == '\0')
        return 0;

    /* 'true' if all digits */
    for (i=0; ifname[i]; i++) {
        char c = ifname[i];

        if (c < '0' || '9' < c)
            result = 0;
    }

    return result;
}


/***************************************************************************
 * Used on Windows: if the adapter name is a numeric index, convert it to
 * the full name.
 ***************************************************************************/
const char *
rawsock_win_name(const char *ifname)
{
    if (is_numeric_index(ifname)) {
        const char *new_adapter_name;

        new_adapter_name = adapter_from_index(atoi(ifname));
        if (new_adapter_name)
            return new_adapter_name;
    }

    return ifname;
}


/***************************************************************************
 * Configure the socket to not capture transmitted packets. This is needed
 * because we transmit packets at a rate of millions per second, which will
 * overwhelm the receive thread.
 *
 * PORTABILITY: Windows doesn't seem to support this feature, so instead
 * what we do is apply a BPF filter to ignore the transmits, so that they
 * still get filtered at a low level.
 ***************************************************************************/
void
rawsock_ignore_transmits(struct Adapter *adapter, const char *ifname)
{
    if (adapter->ring) {
        /* PORTABILITY: don't do anything for PF_RING, because it's
         * actually done when we create the adapter, because we can't
         * reconfigure the adapter after it's been activated. */
        return;
    }

    if (adapter->pcap) {
        int err;
        err = PCAP.setdirection(adapter->pcap, PCAP_D_IN);
        if (err) {
            ; //PCAP.perror(adapter->pcap, "if: pcap_setdirection(IN)");
        } else {
            LOG(2, "if:%s: not receiving transmits\n", ifname);
        }
    }
}

/***************************************************************************
 ***************************************************************************/
static void
rawsock_close_adapter(struct Adapter *adapter)
{
#if defined(__linux__)
    /* Close/fallback any pending batch while the pcap TX fallback is still
     * open, then release the TX ring mapping/socket. */
    rawsock_txbatch_close(adapter);
    rawsock_txring_release(adapter);
#endif
    if (adapter->ring) {
        PFRING.close(adapter->ring);
    }
    if (adapter->pcap) {
        PCAP.close(adapter->pcap);
    }
    if (adapter->sendq) {
        PCAP.sendqueue_destroy(adapter->sendq);
    }

    free(adapter);
}

/***************************************************************************
 * Does the name look like a PF_RING DNA adapter? Common names are:
 * dna0
 * dna1
 * dna0@1
 *
 ***************************************************************************/
static int
is_pfring_dna(const char *name)
{
    if (strlen(name) < 4)
        return 0;
    if (memcmp(name, "zc:", 3) == 0)
        return 1;
    if (memcmp(name, "dna", 3) != 0)
        return 0;

    name +=3;

    if (!isdigit(name[0]&0xFF))
        return 0;
    while (isdigit(name[0]&0xFF))
        name++;

    if (name[0] == '\0')
        return 1;

    if (name[0] != '@')
        return 0;
    else
        name++;

    if (!isdigit(name[0]&0xFF))
        return 0;
    while (isdigit(name[0]&0xFF))
        name++;

    if (name[0] == '\0')
        return 1;
    else
        return 0;
}



/***************************************************************************
 ***************************************************************************/
struct Adapter *
rawsock_init_adapter(const char *adapter_name,
                     unsigned is_pfring,
                     unsigned is_sendq,
                     unsigned is_packet_trace,
                     unsigned is_offline,
                     const char *bpf_filter,
                     unsigned is_vlan,
                     unsigned vlan_id)
{
    struct Adapter *adapter;
    char errbuf[PCAP_ERRBUF_SIZE] = "pcap";

    adapter = CALLOC(1, sizeof(*adapter));
    adapter->tx_fd = -1;
    adapter->tx_batch_fd = -1;
    adapter->is_packet_trace = is_packet_trace;
    adapter->pt_start = 1.0 * pixie_gettime() / 1000000.0;

    adapter->is_vlan = is_vlan;
    adapter->vlan_id = vlan_id;
    
    if (is_offline)
        return adapter;

    /*----------------------------------------------------------------
     * PORTABILITY: WINDOWS
     * If is all digits index, then look in indexed list
     *----------------------------------------------------------------*/
    if (is_numeric_index(adapter_name)) {
        const char *new_adapter_name;

        new_adapter_name = adapter_from_index(atoi(adapter_name));
        if (new_adapter_name == 0) {
            fprintf(stderr, "pcap_open_live(%s) error: bad index\n",
                    adapter_name);
            return 0;
        } else
            adapter_name = new_adapter_name;
    }

    /*----------------------------------------------------------------
     * PORTABILITY: PF_RING
     *  If we've been told to use --pfring, then attempt to open the
     *  network adapter using the PF_RING API rather than libpcap.
     *  Since a lot of things can go wrong, we do a lot of extra
     *  logging here.
     *----------------------------------------------------------------*/
    if(is_pfring && !is_pfring_dna(adapter_name)){ /*First ensure pfring dna adapter is available*/
        fprintf(stderr,"No pfring adapter available. Please install pfring or run masscan without the --pfring option.\n");
        return 0;
    }

    if (is_pfring_dna(adapter_name)) {
        int err;
        unsigned version;

        /*
         * Open
         *
         * TODO: Do we need the PF_RING_REENTRANT flag? We only have one
         * transmit and one receive thread, so I don't think we need it.
         * Also, this reduces performance in half, from 12-mpps to
         * 6-mpps.
         * NOTE: I don't think it needs the "re-entrant" flag, because it
         * transmit and receive are separate functions?
         */
        LOG(2, "pfring:'%s': opening...\n", adapter_name);
        adapter->ring = PFRING.open(adapter_name, 1500, 0);//PF_RING_REENTRANT);
        adapter->pcap = (pcap_t*)adapter->ring;
        adapter->link_type = 1;
        if (adapter->ring == NULL) {
            LOG(0, "pfring:'%s': OPEN ERROR: %s\n",
                adapter_name, strerror(errno));
            return 0;
        } else
            LOG(1, "pfring:'%s': successfully opened\n", adapter_name);

        /*
         * Housekeeping
         */
        PFRING.set_application_name(adapter->ring, "masscan");
        PFRING.version(adapter->ring, &version);
        LOG(1, "pfring: version %d.%d.%d\n",
                (version >> 16) & 0xFFFF,
                (version >> 8) & 0xFF,
                (version >> 0) & 0xFF);

        LOG(2, "pfring:'%s': setting direction\n", adapter_name);
        err = PFRING.set_direction(adapter->ring, rx_only_direction);
        if (err) {
            fprintf(stderr, "pfring:'%s': setdirection = %d\n",
                    adapter_name, err);
        } else
            LOG(2, "pfring:'%s': direction success\n", adapter_name);

        /*
         * Activate
         *
         * PF_RING requires a separate activation step.
         */
        LOG(2, "pfring:'%s': activating\n", adapter_name);
        err = PFRING.enable_ring(adapter->ring);
        if (err != 0) {
                LOG(0, "pfring: '%s': ENABLE ERROR: %s\n",
                    adapter_name, strerror(errno));
                PFRING.close(adapter->ring);
                adapter->ring = 0;
                return 0;
        } else
            LOG(1, "pfring:'%s': successfully enabled\n", adapter_name);

        return adapter;
    }

    /*----------------------------------------------------------------
     * Kludge: for using files
     *----------------------------------------------------------------*/
    if (memcmp(adapter_name, "file:", 5) == 0) {
        LOG(1, "pcap: file: %s\n", adapter_name+5);
        is_pcap_file = 1;

        adapter->pcap = PCAP.open_offline(adapter_name+5, errbuf);
        adapter->link_type = PCAP.datalink(adapter->pcap);
    }
    /*----------------------------------------------------------------
     * PORTABILITY: LIBPCAP
     *
     * This is the standard that should work everywhere.
     *----------------------------------------------------------------*/
    {
        int err;
        LOG(1, "[+] if(%s): pcap: %s\n", adapter_name, PCAP.lib_version());
        LOG(2, "[+] if(%s): opening...\n", adapter_name);

        /* This reserves resources, but doesn't actually open the 
         * adapter until we call pcap_activate */
        adapter->pcap = PCAP.create(adapter_name, errbuf);
        if (adapter->pcap == NULL) {
            adapter->pcap = PCAP.open_live(
                        adapter_name,           /* interface name */
                        2048,                   /* max packet size (RX drops >1514 anyway) */
                        8,                      /* promiscuous mode */
                        1000,                   /* read timeout in milliseconds */
                        errbuf);
            if (adapter->pcap == NULL) {
                LOG(0, "FAIL:%s: can't open adapter: %s\n", adapter_name, errbuf);
                if (strstr(errbuf, "perm")) {
                    LOG(0, "FAIL: permission denied\n");
                    LOG(0, " [hint] need to sudo or run as root or something\n");
                }
                return 0;
            }
        } else {
            /* Snaplen 2048: the receive loop drops packets over 1514
             * bytes, so capturing 64 KiB only wastes ring space and
             * copy time per packet. */
            err = PCAP.set_snaplen(adapter->pcap, 2048);
            if (err) {
                PCAP.perror(adapter->pcap, "if: set_snaplen");
                goto pcap_error;
            }

            err = PCAP.set_promisc(adapter->pcap, 8);
            if (err) {
                PCAP.perror(adapter->pcap, "if: set_promisc");
                goto pcap_error;
            }

            err = PCAP.set_timeout(adapter->pcap, 1000);
            if (err) {
                PCAP.perror(adapter->pcap, "if: set_timeout");
                goto pcap_error;
            }

            err = PCAP.set_immediate_mode(adapter->pcap, 1);
            if (err) {
                PCAP.perror(adapter->pcap, "if: set_immediate_mode");
                goto pcap_error;
            }

            /* Large capture ring: the default libpcap buffer (~2 MiB)
             * drops packets during bursts long before the CPU is the
             * bottleneck. 128 MiB here, capped by net.core.rmem_max
             * (raised by scripts/vps-tune.sh). Non-fatal on failure:
             * old libpcap just keeps its default buffer. */
            err = PCAP.set_buffer_size(adapter->pcap, 128 * 1024 * 1024);
            if (err < 0) {
                LOG(1, "[-] if(%s): set_buffer_size(128MiB) failed: %s (continuing with default buffer)\n",
                    adapter_name, PCAP.geterr(adapter->pcap));
            } else if (err > 0) {
                LOG(2, "[-] if(%s): set_buffer_size warning: %s\n",
                    adapter_name, PCAP.geterr(adapter->pcap));
            }

            /* If errors happen, they aren't likely to happen above, but will
             * happen where when they are applied */
            err = PCAP.activate(adapter->pcap);
            switch (err) {
            case 0:
                /* drop down below */
                break;
            case PCAP_ERROR_PERM_DENIED:
                LOG(0, "[-] FAIL: permission denied\n");
                LOG(0, "    [hint] need to sudo or run as root or something\n");
                goto pcap_error;
            default:
	            LOG(0, "[-] if(%s): activate:%d: %s\n", adapter_name, err, PCAP.geterr(adapter->pcap));
                if (err < 0)
                    goto pcap_error;
            }
        }

        LOG(1, "[+] if(%s): successfully opened\n", adapter_name);

        

        /* Figure out the link-type. We suport Ethernet and IP */
        adapter->link_type = PCAP.datalink(adapter->pcap);
        switch (adapter->link_type) {
            case -1:
                PCAP.perror(adapter->pcap, "if: datalink");
                goto pcap_error;
            case 0: /* Null/Loopback [VPN tunnel] */
                LOG(1, "[+] if(%s): VPN tunnel interface found\n", adapter_name);
                break;
            case 1: /* Ethernet */
            case 12: /* IP Raw */
                break;
            default:
                LOG(0, "[-] if(%s): unknown data link type: %u(%s)\n",
                        adapter_name,
                        adapter->link_type,
                        PCAP.datalink_val_to_name(adapter->link_type));
                break;
        }

    }

    /*----------------------------------------------------------------
     * Optional kernel capture filter (run-sharded passes one per shard).
     *
     * libpcap compiles this to classic BPF and attaches it to the live
     * capture before packets are read, so unrelated replies never enter
     * this process's pcap ring or userspace. Filtering is an optimization
     * only: if the symbols are unavailable or compile/install fails, keep
     * capturing unfiltered. That is slower but cannot lose scan results.
     *----------------------------------------------------------------*/
    if (!is_pcap_file && adapter->pcap != NULL
            && bpf_filter != NULL && bpf_filter[0] != '\0') {
        if (PCAP.compile == NULL || PCAP.setfilter == NULL) {
            LOG(0, "[-] if(%s): capture filter unavailable in this libpcap; continuing unfiltered\n",
                adapter_name);
        } else {
            struct bpf_program program;
            int filter_err;

            memset(&program, 0, sizeof(program));
            /* All-ones netmask is libpcap's "unknown" mask. The generated
             * filters use only ARP/ICMP/TCP and dst portrange, not broadcast
             * shorthand, so they do not depend on the network mask. */
            filter_err = PCAP.compile(adapter->pcap, &program, bpf_filter, 1, 0xFFFFFFFFu);
            if (filter_err != 0) {
                const char *msg = PCAP.geterr ? PCAP.geterr(adapter->pcap) : NULL;
                LOG(0, "[-] if(%s): capture filter compile failed: %s; continuing unfiltered\n",
                    adapter_name, msg ? msg : "unknown error");
            } else {
                filter_err = PCAP.setfilter(adapter->pcap, &program);
                if (filter_err != 0) {
                    const char *msg = PCAP.geterr ? PCAP.geterr(adapter->pcap) : NULL;
                    LOG(0, "[-] if(%s): capture filter install failed: %s; continuing unfiltered\n",
                        adapter_name, msg ? msg : "unknown error");
                } else {
                    LOG(1, "[+] if(%s): capture filter installed: %s\n",
                        adapter_name, bpf_filter);
                }
                if (PCAP.freecode != NULL)
                    PCAP.freecode(&program);
            }
        }
    }

    /*----------------------------------------------------------------
     * AF_PACKET TX (Linux): default to the normal-kernel-path sendmmsg
     * batch. MASSCAN_TXRING=1 opts into preferring the mmap TX ring; if
     * that is disabled, unavailable or fails to open, use sendmmsg. If
     * neither is active, transmit uses libpcap as before.
     *----------------------------------------------------------------*/
    snprintf(adapter->tx_ifname, sizeof(adapter->tx_ifname), "%s", adapter_name);
#if defined(__linux__)
    if (!is_pcap_file && adapter->link_type != -1) {
        if (getenv("MASSCAN_TXRING") != NULL) {
            rawsock_txring_open(adapter, adapter_name);
            if (adapter->tx_ring == NULL)
                (void)rawsock_txbatch_open(adapter, adapter_name);
        } else {
            (void)rawsock_txbatch_open(adapter, adapter_name);
            if (adapter->tx_batch == NULL)
                rawsock_txring_open(adapter, adapter_name);
        }
    }
#endif

    /*----------------------------------------------------------------
     * PORTABILITY: WINDOWS
     *
     * The transmit rate on Windows is really slow, like 40-kpps.
     * The speed can be increased by using the "sendqueue" feature
     * to roughly 300-kpps.
     *----------------------------------------------------------------*/
    adapter->sendq = 0;
#if defined(WIN32)
    if (is_sendq)
        adapter->sendq = PCAP.sendqueue_alloc(SENDQ_SIZE);
#endif


    return adapter;
pcap_error:
    if (adapter->pcap) {
        PCAP.close(adapter->pcap);
        adapter->pcap = NULL;
    }
    if (adapter->pcap == NULL) {
        if (strcmp(adapter_name, "vmnet1") == 0) {
            LOG(0, " [hint] VMware on Macintosh doesn't support masscan\n");
        }
        return 0;
    }

    return NULL;
}



/***************************************************************************
 * for testing when two Windows adapters have the same name. Sometimes
 * the \Device\NPF_ string is prepended, sometimes not.
 ***************************************************************************/
int
rawsock_is_adapter_names_equal(const char *lhs, const char *rhs)
{
    if (memcmp(lhs, "\\Device\\NPF_", 12) == 0)
        lhs += 12;
    if (memcmp(rhs, "\\Device\\NPF_", 12) == 0)
        rhs += 12;
    return strcmp(lhs, rhs) == 0;
}


/***************************************************************************
 * Runs some tests when the "--debug if" option is given on the
 * command-line. This is useful to figure out why the interface you
 * are accessing doesn't work.
 ***************************************************************************/
int
rawsock_selftest_if(const char *ifname)
{
    int err;
    ipv4address_t ipv4 = 0;
    ipv6address_t ipv6;
    ipv4address_t router_ipv4 = 0;
    macaddress_t source_mac = {{0,0,0,0,0,0}};
    struct Adapter *adapter;
    char ifname2[246];
    ipaddress_formatted_t fmt;

    /*
     * Get the interface
     */
    if (ifname == NULL || ifname[0] == 0) {
        err = rawsock_get_default_interface(ifname2, sizeof(ifname2));
        if (err) {
            printf("[-] if = not found (err=%d)\n", err);
            return -1;
        }
        ifname = ifname2;
    }
    printf("[+] if = %s\n", ifname);

    /*
     * Initialize the adapter.
     */
    adapter = rawsock_init_adapter(ifname, 0, 0, 0, 0, 0, 0, 0);
    if (adapter == 0) {
        printf("[-] pcap = failed\n");
        return -1;
    } else {
        printf("[+] pcap = opened\n");
    }

    /* IPv4 address */
    ipv4 = rawsock_get_adapter_ip(ifname);
    if (ipv4 == 0) {
        printf("[-] source-ipv4 = not found (err)\n");
    } else {
        fmt = ipv4address_fmt(ipv4);
        printf("[+] source-ipv4 = %s\n", fmt.string);
    }

    /* IPv6 address */
    ipv6 = rawsock_get_adapter_ipv6(ifname);
    if (ipv6address_is_zero(ipv6)) {
        printf("[-] source-ipv6 = not found\n");
    } else {
        fmt = ipv6address_fmt(ipv6);
        printf("[+] source-ipv6 = [%s]\n", fmt.string);
    }

    /* MAC address */
    err = rawsock_get_adapter_mac(ifname, source_mac.addr);
    if (err) {
        printf("[-] source-mac = not found (err=%d)\n", err);
    } else {
        fmt = macaddress_fmt(source_mac);
        printf("[+] source-mac = %s\n", fmt.string);
    }

    switch (adapter->link_type) {
    case 0:
            printf("[+] router-ip = implicit\n");
            printf("[+] router-mac = implicit\n");
            break;
    default:
        /* IPv4 router IP address */
        err = rawsock_get_default_gateway(ifname, &router_ipv4);
        if (err) {
            fprintf(stderr, "[-] router-ip = not found(err=%d)\n", err);
        } else {
            fmt = ipv4address_fmt(router_ipv4);
            printf("[+] router-ip = %s\n", fmt.string);
        }

        /* IPv4 router MAC address */
        {
            macaddress_t router_mac = {{0,0,0,0,0,0}};
            
            stack_arp_resolve(
                    adapter,
                    ipv4,
                    source_mac,
                    router_ipv4,
                    &router_mac);

            if (macaddress_is_zero(router_mac)) {
                printf("[-] router-mac-ipv4 = not found\n");
            } else {
                fmt = macaddress_fmt(router_mac);
                printf("[+] router-mac-ipv4 = %s\n", fmt.string);
            }
        }
        

        /*
         * IPv6 router MAC address.
         * If it's not configured, then we need to send a (synchronous) query
         * to the network in order to discover the location of routers on
         * the local network
         */
        if (!ipv6address_is_zero(ipv6)) {
            macaddress_t router_mac = {{0,0,0,0,0,0}};
            
            stack_ndpv6_resolve(
                    adapter,
                    ipv6,
                    source_mac,
                    &router_mac);

            if (macaddress_is_zero(router_mac)) {
                printf("[-] router-mac-ipv6 = not found\n");
            } else {
                fmt = macaddress_fmt(router_mac);
                printf("[+] router-mac-ipv6 = %s\n", fmt.string);
            }
        }
    }
    
    rawsock_close_adapter(adapter);
    return 0;
}



/***************************************************************************
 ***************************************************************************/
int
rawsock_selftest()
{

    return 0;
}

