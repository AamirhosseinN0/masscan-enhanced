/*
 * ringtest.c -- minimal canonical AF_PACKET TX-ring sender (diagnosis).
 *
 * Sends ONE broadcast ARP who-has request via a PACKET_TX_RING socket,
 * built exactly like the kernel selftests (psock_tpacket): VERSION ->
 * TX_RING -> mmap -> bind (hatype/pkttype/halen/address filled), frame
 * filled, tp_status=TP_STATUS_SEND_REQUEST, flush via sendto(NULL).
 *
 * A separate sniffing AF_PACKET socket then listens for 4 seconds and
 * reports every frame (pkttype: 0=HOST 1=BROADCAST 4=OUTGOING), the
 * ethertype, and a hexdump of the first outgoing tap copy -- i.e. the
 * exact bytes the kernel tried to put on the wire. PASS = gateway ARP
 * reply (OPER=2 from the gateway IP) was received.
 *
 * Usage: ringtest <iface> <gateway-ip> <our-ip> <our-mac> <bypass 0|1> <single|multi>
 * Exit: 0 = reply seen, 2 = no reply, 1 = setup error.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <poll.h>
#include <time.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if_arp.h>

static int parse_mac(const char *s, unsigned char mac[6])
{
    unsigned int a[6];
    int i;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]) != 6)
        return -1;
    for (i = 0; i < 6; i++) mac[i] = (unsigned char)a[i];
    return 0;
}

static void hexdump(const unsigned char *p, unsigned int n)
{
    unsigned int i;
    for (i = 0; i < n; i++) {
        if (i % 16 == 0) printf("\n  %04x: ", i);
        printf("%02x ", p[i]);
    }
    printf("\n");
}

int main(int argc, char **argv)
{
    const char *ifname, *gw_s, *ourip_s, *mac_s;
    int bypass, multi;
    unsigned ifindex;
    unsigned char ourmac[6];
    unsigned char frame_pkt[60];
    struct in_addr gw_addr, our_addr;
    int txfd, sfd, one = 1, version = TPACKET_V2;
    struct tpacket_req req;
    void *ring;
    size_t ring_len;
    struct sockaddr_ll sll, sn_sll;
    struct tpacket2_hdr *hdr;
    ssize_t r;
    int reply_seen = 0, dumped = 0;
    time_t deadline;
    unsigned char buf[2048];

    if (argc != 7) {
        fprintf(stderr, "usage: %s <iface> <gw-ip> <our-ip> <our-mac> <bypass0|1> <single|multi>\n", argv[0]);
        return 1;
    }
    ifname = argv[1]; gw_s = argv[2]; ourip_s = argv[3]; mac_s = argv[4];
    bypass = atoi(argv[5]);
    multi = (strcmp(argv[6], "multi") == 0);
    printf("ringtest: iface=%s gw=%s ourip=%s mac=%s bypass=%d layout=%s\n",
           ifname, gw_s, ourip_s, mac_s, bypass, multi ? "multi" : "single");

    ifindex = if_nametoindex(ifname);
    if (!ifindex) { fprintf(stderr, "if_nametoindex failed\n"); return 1; }
    if (parse_mac(mac_s, ourmac) != 0) { fprintf(stderr, "bad mac\n"); return 1; }
    if (!inet_aton(gw_s, &gw_addr) || !inet_aton(ourip_s, &our_addr)) {
        fprintf(stderr, "bad ip\n"); return 1;
    }

    /* --- sniff socket (bound first so we cannot miss our own frame) --- */
    sfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sfd < 0) { perror("sniff socket"); return 1; }
    memset(&sn_sll, 0, sizeof(sn_sll));
    sn_sll.sll_family = AF_PACKET;
    sn_sll.sll_protocol = htons(ETH_P_ALL);
    sn_sll.sll_ifindex = (int)ifindex;
    if (bind(sfd, (struct sockaddr*)&sn_sll, sizeof(sn_sll)) != 0) {
        perror("sniff bind"); return 1;
    }
    {
        struct packet_mreq mr;
        memset(&mr, 0, sizeof(mr));
        mr.mr_ifindex = (int)ifindex;
        mr.mr_type = PACKET_MR_PROMISC;
        setsockopt(sfd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
    }

    /* --- TX ring socket, canonical order --- */
    txfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (txfd < 0) { perror("tx socket"); return 1; }
    if (setsockopt(txfd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) != 0) {
        perror("PACKET_VERSION"); return 1;
    }
    memset(&req, 0, sizeof(req));
    if (multi) {
        req.tp_block_size = 65536; req.tp_block_nr = 8;
        req.tp_frame_size = 2048;  req.tp_frame_nr = 256;
    } else {
        req.tp_block_size = 2048 * 16384; req.tp_block_nr = 1;
        req.tp_frame_size = 2048;         req.tp_frame_nr = 16384;
    }
    if (setsockopt(txfd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req)) != 0) {
        perror("PACKET_TX_RING"); return 1;
    }
    ring_len = (size_t)req.tp_block_size * req.tp_block_nr;
    ring = mmap(NULL, ring_len, PROT_READ | PROT_WRITE, MAP_SHARED, txfd, 0);
    if (ring == MAP_FAILED) { perror("mmap"); return 1; }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    sll.sll_hatype = htons(ARPHRD_ETHER);
    sll.sll_pkttype = PACKET_HOST;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, ourmac, 6);
    if (bind(txfd, (struct sockaddr*)&sll, sizeof(sll)) != 0) {
        perror("tx bind"); return 1;
    }
    if (bypass && setsockopt(txfd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one)) != 0) {
        perror("PACKET_QDISC_BYPASS (continuing)");
    }

    /* --- build broadcast ARP who-has --- */
    memset(frame_pkt, 0, sizeof(frame_pkt));
    memset(frame_pkt, 0xff, 6);
    memcpy(frame_pkt + 6, ourmac, 6);
    frame_pkt[12] = 0x08; frame_pkt[13] = 0x06;              /* ethertype ARP */
    frame_pkt[14] = 0x00; frame_pkt[15] = 0x01;              /* htype ether */
    frame_pkt[16] = 0x08; frame_pkt[17] = 0x00;              /* ptype IPv4 */
    frame_pkt[18] = 6;    frame_pkt[19] = 4;                 /* halen/plen */
    frame_pkt[20] = 0x00; frame_pkt[21] = 0x01;              /* oper request */
    memcpy(frame_pkt + 22, ourmac, 6);
    memcpy(frame_pkt + 28, &our_addr.s_addr, 4);
    memcpy(frame_pkt + 38, &gw_addr.s_addr, 4);

    /* --- fill ring frame 0 (selftest style) --- */
    hdr = (struct tpacket2_hdr*)ring;
    printf("frame0 pre : tp_status=%u (available expected 0)\n", hdr->tp_status);
    memcpy((unsigned char*)ring + TPACKET2_HDRLEN, frame_pkt, 60);
    hdr->tp_len = 60;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    hdr->tp_status = TP_STATUS_SEND_REQUEST;

    r = sendto(txfd, NULL, 0, 0, (struct sockaddr*)&sll, sizeof(sll));
    printf("sendto ret=%zd errno=%d (%s)\n", r, errno, strerror(errno));
    usleep(200000);
    printf("frame0 post: tp_status=%u tp_len=%u (SEND_REQUEST=5? AVAILABLE=0 SENDING=2)\n",
           hdr->tp_status, hdr->tp_len);

    /* --- sniff for 4 seconds --- */
    deadline = time(NULL) + 4;
    while (time(NULL) <= deadline && !reply_seen) {
        struct pollfd pfd;
        pfd.fd = sfd; pfd.events = POLLIN; pfd.revents = 0;
        if (poll(&pfd, 1, 500) <= 0) continue;
        if (!(pfd.revents & POLLIN)) continue;
        {
            unsigned char abuf[256];
            struct iovec iov;
            struct msghdr msg;
            struct sockaddr_ll from;
            ssize_t n;
            memset(&abuf, 0, sizeof(abuf));
            memset(&msg, 0, sizeof(msg));
            memset(&from, 0, sizeof(from));
            iov.iov_base = buf; iov.iov_len = sizeof(buf);
            msg.msg_iov = &iov; msg.msg_iovlen = 1;
            msg.msg_name = &from; msg.msg_namelen = sizeof(from);
            msg.msg_control = abuf; msg.msg_controllen = sizeof(abuf);
            n = recvmsg(sfd, &msg, 0);
            if (n < 14) continue;
            {
                unsigned int etype = (buf[12] << 8) | buf[13];
                int is_out = (from.sll_pkttype == PACKET_OUTGOING);
                printf("sniff: len=%zd pkttype=%hhu etype=0x%04x", n, from.sll_pkttype, etype);
                if (etype == 0x0806 && n >= 42) {
                    unsigned int oper = (buf[20] << 8) | buf[21];
                    struct in_addr sip;
                    memcpy(&sip.s_addr, buf + 28, 4);
                    printf(" ARP oper=%u sender=%s", oper, inet_ntoa(sip));
                    if (!is_out && oper == 2 &&
                        memcmp(buf + 28, &gw_addr.s_addr, 4) == 0)
                        reply_seen = 1;
                }
                printf("\n");
                if (is_out && !dumped) {
                    dumped = 1;
                    printf("wire bytes of first outgoing frame (kernel tap copy):");
                    hexdump(buf, n < 60 ? (unsigned int)n : 60);
                }
            }
        }
    }
    printf("RESULT bypass=%d layout=%s : %s\n", bypass,
           multi ? "multi" : "single", reply_seen ? "PASS (reply received)" : "FAIL (no reply)");
    return reply_seen ? 0 : 2;
}
