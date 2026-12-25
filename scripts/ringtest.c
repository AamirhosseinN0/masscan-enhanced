/*
 * ringtest.c -- minimal AF_PACKET TX-ring sender variants (diagnosis).
 *
 * Sends ONE broadcast ARP who-has request via a PACKET_TX_RING socket in
 * one of four modes, then sniffs (separate AF_PACKET socket, FILTERED:
 * only ARP frames and our own outgoing frames are printed) for a gateway
 * ARP reply. PASS = reply (OPER=2 from the gateway IP) received.
 *
 * Modes:
 *   raw-all      SOCK_RAW, protocol ETH_P_ALL everywhere (baseline)
 *   raw-arpproto SOCK_RAW, protocol ETH_P_ARP (socket/bind/sendto)
 *   raw-tpmac    like raw-all but hdr->tp_mac = TPACKET2_HDRLEN set
 *   dgram        SOCK_DGRAM ring: frame = ARP payload only (28 bytes),
 *                kernel prepends eth header from sll_addr (broadcast)
 *   trig-null    raw-all but flush via sendto(fd,NULL,0,0,NULL,0)
 *   trig-msg     raw-all but flush via sendmsg(empty iov, no name)
 *   trig-mac     raw-all but flush sockaddr sll_addr = broadcast MAC
 *   trig-sllzero raw-all but flush sockaddr zeroed like masscan's
 *                submit (hatype=0, halen=0, addr zero) -- replica mode
 *   trig-ap      ETH_P_ALL socket (like masscan) but trigger protocol
 *                ETH_P_ARP -- isolates socket-vs-trigger protocol
 *   arpproto-tcp ETH_P_ARP socket with an ethertype-0x0800 TCP frame
 *                (tap-copy test: does an ARP socket gate TCP frames?)
 *   dgram-tpmac  like dgram but hdr->tp_mac = TPACKET2_HDRLEN set
 * All modes also print /sys tx_packets delta (driver-level proof).
 *
 * Usage: ringtest <iface> <gateway-ip> <our-ip> <our-mac> <mode>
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

enum { MODE_RAW_ALL, MODE_RAW_ARPPROTO, MODE_RAW_TPMAC, MODE_DGRAM,
       MODE_TRIG_NULL, MODE_TRIG_MSG, MODE_TRIG_MAC, MODE_TRIG_SLLZERO,
       MODE_TRIG_AP, MODE_ARPPROTO_TCP, MODE_DGRAM_TPMAC };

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

static long long read_tx_packets(const char *ifname)
{
    char path[128];
    char buf[64];
    FILE *f;
    long long v = -1;
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_packets", ifname);
    f = fopen(path, "r");
    if (!f) return -1;
    if (fgets(buf, sizeof(buf), f)) v = strtoll(buf, NULL, 10);
    fclose(f);
    return v;
}

int main(int argc, char **argv)
{
    const char *ifname, *gw_s, *ourip_s, *mac_s, *mode_s;
    int mode;
    unsigned ifindex;
    unsigned char ourmac[6];
    unsigned char pkt[60];
    unsigned int pkt_len;
    struct in_addr gw_addr, our_addr;
    int txfd, sfd, version = TPACKET_V2;
    struct tpacket_req req;
    void *ring;
    struct sockaddr_ll sll, sn_sll;
    struct tpacket2_hdr *hdr;
    ssize_t r;
    int reply_seen = 0, dumped = 0;
    long suppressed = 0, total = 0;
    long long tx_before = -1, tx_after = -1;
    time_t deadline;
    unsigned char buf[2048];

    if (argc != 6) {
        fprintf(stderr, "usage: %s <iface> <gw-ip> <our-ip> <our-mac> <raw-all|raw-arpproto|raw-tpmac|dgram|trig-null|trig-msg|trig-mac|trig-sllzero|trig-ap|arpproto-tcp|dgram-tpmac>\n", argv[0]);
        return 1;
    }
    ifname = argv[1]; gw_s = argv[2]; ourip_s = argv[3]; mac_s = argv[4]; mode_s = argv[5];
    if (strcmp(mode_s, "raw-all") == 0) mode = MODE_RAW_ALL;
    else if (strcmp(mode_s, "raw-arpproto") == 0) mode = MODE_RAW_ARPPROTO;
    else if (strcmp(mode_s, "raw-tpmac") == 0) mode = MODE_RAW_TPMAC;
    else if (strcmp(mode_s, "dgram") == 0) mode = MODE_DGRAM;
    else if (strcmp(mode_s, "trig-null") == 0) mode = MODE_TRIG_NULL;
    else if (strcmp(mode_s, "trig-msg") == 0) mode = MODE_TRIG_MSG;
    else if (strcmp(mode_s, "trig-mac") == 0) mode = MODE_TRIG_MAC;
    else if (strcmp(mode_s, "trig-sllzero") == 0) mode = MODE_TRIG_SLLZERO;
    else if (strcmp(mode_s, "trig-ap") == 0) mode = MODE_TRIG_AP;
    else if (strcmp(mode_s, "arpproto-tcp") == 0) mode = MODE_ARPPROTO_TCP;
    else if (strcmp(mode_s, "dgram-tpmac") == 0) mode = MODE_DGRAM_TPMAC;
    else { fprintf(stderr, "bad mode\n"); return 1; }
    printf("ringtest: iface=%s gw=%s ourip=%s mac=%s mode=%s\n",
           ifname, gw_s, ourip_s, mac_s, mode_s);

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

    /* --- TX ring socket --- */
    txfd = socket(AF_PACKET,
                  (mode == MODE_DGRAM || mode == MODE_DGRAM_TPMAC) ? SOCK_DGRAM : SOCK_RAW,
                  htons((mode == MODE_RAW_ARPPROTO || mode == MODE_ARPPROTO_TCP ||
                         mode == MODE_DGRAM || mode == MODE_DGRAM_TPMAC)
                        ? ETH_P_ARP : ETH_P_ALL));
    if (txfd < 0) { perror("tx socket"); return 1; }
    if (setsockopt(txfd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) != 0) {
        perror("PACKET_VERSION"); return 1;
    }
    memset(&req, 0, sizeof(req));
    req.tp_block_size = 2048 * 16384; req.tp_block_nr = 1;
    req.tp_frame_size = 2048;         req.tp_frame_nr = 16384;
    if (setsockopt(txfd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req)) != 0) {
        perror("PACKET_TX_RING"); return 1;
    }
    ring = mmap(NULL, (size_t)req.tp_block_size * req.tp_block_nr,
                PROT_READ | PROT_WRITE, MAP_SHARED, txfd, 0);
    if (ring == MAP_FAILED) { perror("mmap"); return 1; }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons((mode == MODE_RAW_ARPPROTO || mode == MODE_ARPPROTO_TCP ||
                              mode == MODE_DGRAM || mode == MODE_DGRAM_TPMAC)
                             ? ETH_P_ARP : ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    sll.sll_hatype = htons(ARPHRD_ETHER);
    sll.sll_pkttype = PACKET_HOST;
    sll.sll_halen = 6;
    if (mode == MODE_DGRAM || mode == MODE_DGRAM_TPMAC)
        memset(sll.sll_addr, 0xff, 6);      /* dest = broadcast */
    else
        memcpy(sll.sll_addr, ourmac, 6);
    if (bind(txfd, (struct sockaddr*)&sll, sizeof(sll)) != 0) {
        perror("tx bind"); return 1;
    }
    /* NOTE: no PACKET_QDISC_BYPASS here so the sniff socket's tap can
     * see the exact outgoing wire bytes of our frame. */

    /* --- build frame --- */
    memset(pkt, 0, sizeof(pkt));
    if (mode == MODE_DGRAM || mode == MODE_DGRAM_TPMAC) {
        /* ARP payload only (28 bytes); kernel prepends eth header. */
        pkt[0] = 0x00; pkt[1] = 0x01;
        pkt[2] = 0x08; pkt[3] = 0x00;
        pkt[4] = 6;    pkt[5] = 4;
        pkt[6] = 0x00; pkt[7] = 0x01;
        memcpy(pkt + 8, ourmac, 6);
        memcpy(pkt + 14, &our_addr.s_addr, 4);
        memcpy(pkt + 24, &gw_addr.s_addr, 4);
        pkt_len = 28;
    } else {
        memset(pkt, 0xff, 6);
        memcpy(pkt + 6, ourmac, 6);
        pkt[12] = 0x08; pkt[13] = 0x06;
        pkt[14] = 0x00; pkt[15] = 0x01;
        pkt[16] = 0x08; pkt[17] = 0x00;
        pkt[18] = 6;    pkt[19] = 4;
        pkt[20] = 0x00; pkt[21] = 0x01;
        memcpy(pkt + 22, ourmac, 6);
        memcpy(pkt + 28, &our_addr.s_addr, 4);
        memcpy(pkt + 38, &gw_addr.s_addr, 4);
        pkt_len = 60;
    }
    if (mode == MODE_ARPPROTO_TCP) {
        /* Overwrite payload with a minimal IPv4/TCP SYN (ethertype 0x0800)
           to test whether an ETH_P_ARP socket gates non-ARP frames.
           Judge by tap copy + tx delta (no reply expected). */
        unsigned int ip_ck = 0;
        int i2;
        pkt[12] = 0x08; pkt[13] = 0x00;
        memset(pkt + 14, 0, 40);
        pkt[14] = 0x45; pkt[15] = 0; pkt[16] = 0; pkt[17] = 40;
        pkt[18] = 0x12; pkt[19] = 0x34;      /* id */
        pkt[22] = 64;                        /* ttl */
        pkt[23] = 6;                         /* proto TCP */
        memcpy(pkt + 26, &our_addr.s_addr, 4);
        memcpy(pkt + 30, &gw_addr.s_addr, 4);
        for (i2 = 14; i2 < 34; i2 += 2)
            ip_ck += (pkt[i2] << 8) | pkt[i2 + 1];
        while (ip_ck >> 16) ip_ck = (ip_ck & 0xffff) + (ip_ck >> 16);
        ip_ck = ~ip_ck & 0xffff;
        pkt[24] = (ip_ck >> 8) & 0xff; pkt[25] = ip_ck & 0xff;
        pkt[34] = 0xC0; pkt[35] = 0x00;      /* sport 49152 */
        pkt[36] = 0x00; pkt[37] = 0x50;      /* dport 80 */
        pkt[38] = 0; pkt[39] = 0; pkt[40] = 0; pkt[41] = 1;  /* seq */
        pkt[46] = 0x50;                      /* data offset 5 */
        pkt[47] = 0x02;                      /* SYN */
        pkt[48] = 0x20; pkt[49] = 0x00;      /* window 8192 */
        pkt_len = 60;
    }

    hdr = (struct tpacket2_hdr*)ring;
    printf("frame0 pre : tp_status=%u (available expected 0)\n", hdr->tp_status);
    memcpy((unsigned char*)ring + TPACKET2_HDRLEN, pkt, pkt_len);
    hdr->tp_len = pkt_len;
    if (mode == MODE_RAW_TPMAC || mode == MODE_DGRAM_TPMAC)
        hdr->tp_mac = TPACKET2_HDRLEN;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    hdr->tp_status = TP_STATUS_SEND_REQUEST;

    tx_before = read_tx_packets(ifname);
    if (mode == MODE_TRIG_NULL) {
        r = sendto(txfd, NULL, 0, 0, NULL, 0);
    } else if (mode == MODE_TRIG_MSG) {
        struct msghdr m;
        struct iovec iv;
        memset(&m, 0, sizeof(m));
        memset(&iv, 0, sizeof(iv));
        m.msg_iov = &iv; m.msg_iovlen = 0;
        r = sendmsg(txfd, &m, 0);
    } else if (mode == MODE_TRIG_SLLZERO) {
        /* exact replica of masscan's submit sockaddr (zeroed fields) */
        struct sockaddr_ll z;
        memset(&z, 0, sizeof(z));
        z.sll_family = AF_PACKET;
        z.sll_protocol = htons(ETH_P_ALL);
        z.sll_ifindex = (int)ifindex;
        r = sendto(txfd, NULL, 0, 0, (struct sockaddr*)&z, sizeof(z));
    } else if (mode == MODE_TRIG_AP) {
        /* ETH_P_ALL socket (like masscan) but ARP trigger protocol */
        struct sockaddr_ll a = sll;
        a.sll_protocol = htons(ETH_P_ARP);
        r = sendto(txfd, NULL, 0, 0, (struct sockaddr*)&a, sizeof(a));
    } else if (mode == MODE_TRIG_MAC) {
        struct sockaddr_ll b = sll;
        memset(b.sll_addr, 0xff, 6);
        r = sendto(txfd, NULL, 0, 0, (struct sockaddr*)&b, sizeof(b));
    } else {
        r = sendto(txfd, NULL, 0, 0, (struct sockaddr*)&sll, sizeof(sll));
    }
    printf("trigger ret=%zd errno=%d (%s)\n", r, errno, strerror(errno));
    usleep(200000);
    printf("frame0 post: tp_status=%u tp_len=%u\n", hdr->tp_status, hdr->tp_len);

    /* --- sniff 4s, FILTERED output --- */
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
            total++;
            {
                unsigned int etype = (buf[12] << 8) | buf[13];
                int is_out = (from.sll_pkttype == PACKET_OUTGOING);
                int is_arp = (etype == 0x0806);
                int ours_out = is_out && n >= 14 &&
                               memcmp(buf + 6, ourmac, 6) == 0 &&
                               (n == 60 || n == 42);
                if (!is_arp && !ours_out) { suppressed++; continue; }
                printf("sniff: len=%zd pkttype=%hhu etype=0x%04x", n, from.sll_pkttype, etype);
                if (is_arp && n >= 42) {
                    unsigned int oper = (buf[20] << 8) | buf[21];
                    struct in_addr sip;
                    memcpy(&sip.s_addr, buf + 28, 4);
                    printf(" ARP oper=%u sender=%s", oper, inet_ntoa(sip));
                    if (!is_out && oper == 2 &&
                        memcmp(buf + 28, &gw_addr.s_addr, 4) == 0)
                        reply_seen = 1;
                }
                printf("\n");
                if (ours_out && !dumped) {
                    dumped = 1;
                    printf("wire bytes of OUR outgoing frame (kernel tap copy):");
                    hexdump(buf, n < 60 ? (unsigned int)n : 60);
                }
            }
        }
    }
    printf("sniff totals: seen=%ld suppressed(background)=%ld ours_tap_copy=%s\n",
           total, suppressed, dumped ? "yes" : "NO");
    tx_after = read_tx_packets(ifname);
    printf("tx_packets: before=%lld after=%lld delta=%lld\n", tx_before, tx_after,
           (tx_before >= 0 && tx_after >= 0) ? (tx_after - tx_before) : -1LL);
    printf("RESULT mode=%s : %s\n", mode_s,
           reply_seen ? "PASS (reply received)" : "FAIL (no reply)");
    return reply_seen ? 0 : 2;
}
