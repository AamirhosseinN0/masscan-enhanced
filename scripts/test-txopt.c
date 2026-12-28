/*
    Unit/regression tests for 5.4 cheaper per-packet TX CPU work.

    Verified here:
    - template_set_target_ipv4 produces byte-identical frames to the
      pre-5.4 generator across protocols, TTL, VLAN, raw-IP and TCP-option
      templates (golden FNV-1a digest plus length framing);
    - the non-security source-selection mixer is deterministic, all 64-bit
      input halves affect its output, and source port masking stays inside
      a shard's power-of-two block;
    - the actual SYN-cookie SipHash values are unchanged for fixed inputs.

    Header-checksum incremental-vs-full equivalence is covered by
    `masscan --selftest` (ipv4_checksum_update_selftest in templ-pkt.c).

    Run through scripts/test-txopt.sh (it builds the needed archive).
*/
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "templ-pkt.h"
#include "templ-opts.h"
#include "templ-payloads.h"
#include "massip-addr.h"
#include "util-mix.h"
#include "syn-cookie.h"

#define EXPECTED_PACKET_DIGEST 0xfbcdb088a1233791ULL

static unsigned failures;

#define CHECK(condition, ...) do {                                      \
    if (!(condition)) {                                                 \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
        fprintf(stderr, __VA_ARGS__);                                   \
        fprintf(stderr, "\n");                                          \
        failures++;                                                     \
    }                                                                   \
} while (0)

static uint64_t digest;

static void
hash_bytes(const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        digest ^= p[i];
        digest *= 1099511628211ULL;
    }
}

static void
hash_packet(const unsigned char *p, size_t n)
{
    unsigned char length[4];
    length[0] = (unsigned char)(n >> 24);
    length[1] = (unsigned char)(n >> 16);
    length[2] = (unsigned char)(n >> 8);
    length[3] = (unsigned char)n;
    hash_bytes(length, 4);
    hash_bytes(p, n);
}

static void
run_grid(struct TemplateSet *t)
{
    static const unsigned ports_them[] = { 0, 1, 53, 80, 443, 4444, 65535 };
    static const unsigned ports_me[] = { 1, 1024, 16384, 32767, 40000, 65535 };
    static const unsigned ips_them[] = { 0x00000000u, 0x01020304u,
                                         0x08080808u, 0x7fffffffu, 0xffffffffu };
    static const unsigned ips_me[] = { 0x00000000u, 0x0a000001u,
                                       0x7f000001u, 0xc0a80102u, 0xffffffffu };
    static const unsigned seqs[] = { 0, 0x00000001u, 0x12345678u,
                                     0x80000000u, 0xffffffffu };
    unsigned char buf[2048];
    size_t i, j, k, l, n;
    size_t length = 0;

    /* TCP through the normal 0..65535 protocol-tagged range. */
    for (i = 0; i < 7; i++) {
        for (j = 0; j < 6; j++) {
            for (k = 0; k < 5; k++) {
                for (l = 0; l < 5; l++) {
                    for (n = 0; n < 5; n++) {
                        template_set_target_ipv4(t, ips_them[k], ports_them[i],
                            ips_me[l], ports_me[j], seqs[n],
                            buf, sizeof(buf), &length);
                        hash_packet(buf, length);
                    }
                }
            }
        }
    }

    /* Protocol-tagged UDP, SCTP, ICMP echo/timestamp. */
    for (i = 0; i < 5; i++) {
        unsigned tagged[5];
        unsigned count = 0;
        unsigned p;
        tagged[count++] = 65536u + ports_them[i];    /* UDP */
        tagged[count++] = 131072u + ports_them[i];   /* SCTP */
        tagged[count++] = 196608u;                   /* ICMP echo */
        tagged[count++] = 196609u;                   /* ICMP timestamp */
        tagged[count++] = 196608u + 1u;
        for (j = 0; j < count; j++) {
            p = tagged[j];
            for (k = 0; k < 5; k++) {
                for (l = 0; l < 5; l++) {
                    for (n = 0; n < 5; n++) {
                        template_set_target_ipv4(t, ips_them[k], p,
                            ips_me[l], ports_me[i], seqs[n],
                            buf, sizeof(buf), &length);
                        hash_packet(buf, length);
                    }
                }
            }
        }
    }

    /* Small output buffer: same clamp behavior as the old stack buffer. */
    {
        unsigned small = 54;
        template_set_target_ipv4(t, 0x01020304u, 443, 0x0a000001u,
            32768, 0x12345678u, buf, small, &length);
        hash_packet(buf, length);
    }
}

static void
init_set(struct TemplateSet *t, struct PayloadsUDP *udp,
         const struct TemplateOptions *opts, int datalink)
{
    macaddress_t src = macaddress_from_bytes("\x02\x00\x00\x00\x00\x01");
    macaddress_t r4 = macaddress_from_bytes("\x02\x00\x00\x00\x00\x02");
    macaddress_t r6 = macaddress_from_bytes("\x02\x00\x00\x00\x00\x03");

    memset(t, 0, sizeof(*t));
    template_packet_init(t, src, r4, r6, udp, NULL, datalink,
                         0x0123456789abcdefULL, opts);
}

static void
test_packet_bytes_match_old_generator(void)
{
    struct TemplateSet t;
    struct TemplateOptions opts;
    struct PayloadsUDP *udp = payloads_udp_create();

    digest = 1469598103934665603ULL;

    memset(&opts, 0, sizeof(opts));
    init_set(&t, udp, &opts, 1);
    run_grid(&t);

    template_set_ttl(&t, 63);
    run_grid(&t);

    template_set_vlan(&t, 100);
    run_grid(&t);

    memset(&opts, 0, sizeof(opts));
    opts.tcp.is_mss = Remove;
    opts.tcp.is_sackok = Add;
    opts.tcp.is_wscale = Add;
    opts.tcp.wscale = 7;
    opts.tcp.is_tsecho = Add;
    init_set(&t, udp, &opts, 1);
    template_set_ttl(&t, 47);
    run_grid(&t);

    memset(&opts, 0, sizeof(opts));
    init_set(&t, NULL, &opts, 12); /* PCAP_DLT_RAW */
    template_set_ttl(&t, 55);
    run_grid(&t);

    payloads_udp_destroy(udp);

    CHECK(digest == EXPECTED_PACKET_DIGEST,
          "packet bytes changed: digest %016llx, expected %016llx",
          (unsigned long long)digest,
          (unsigned long long)EXPECTED_PACKET_DIGEST);
}

static void
test_selection_mixer(void)
{
    static const struct {
        uint64_t sequence;
        uint64_t target;
        uint64_t entropy;
        uint64_t expected;
    } vectors[] = {
        { 0, 0, 0, 0xda98252fc9bbe933ULL },
        { 1, 0, 0, 0xb81fa732f2de0f27ULL },
        { 0, 1, 0, 0xba5e0fd82832dd4aULL },
        { 0x0000000100000000ULL, 0, 0, 0x0324f5d2e7274f7fULL },
        { 0, 0x0000000100000000ULL, 0, 0x2228bf2f88abc2eaULL },
        { 0, 0, 1, 0x9391a98c1959771fULL },
        { 123456789ULL, 987654321ULL, 0x0123456789abcdefULL,
          0x90627f086114568fULL },
        { 0xffffffffffffffffULL, 0xffffffffffffffffULL,
          0xffffffffffffffffULL, 0x887a96af1df7190aULL },
        { 0x8000000000000000ULL, 0x8000000000000000ULL,
          0x8000000000000000ULL, 0x7f833c7093a34e3bULL },
    };
    unsigned i;

    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint64_t got = selection_mix64(vectors[i].sequence,
                                       vectors[i].target,
                                       vectors[i].entropy);
        CHECK(got == vectors[i].expected,
              "selection_mix64 vector %u: got %016llx expected %016llx",
              i, (unsigned long long)got,
              (unsigned long long)vectors[i].expected);
    }

    /* Every bit of either 64-bit input and of entropy must matter. */
    {
        uint64_t base = selection_mix64(0x0123456789abcdefULL,
                                        0xfedcba9876543210ULL,
                                        0x1111222233334444ULL);
        unsigned bit;
        for (bit = 0; bit < 64; bit++) {
            uint64_t a = selection_mix64(
                0x0123456789abcdefULL ^ (1ULL << bit),
                0xfedcba9876543210ULL, 0x1111222233334444ULL);
            uint64_t b = selection_mix64(
                0x0123456789abcdefULL,
                0xfedcba9876543210ULL ^ (1ULL << bit),
                0x1111222233334444ULL);
            uint64_t c = selection_mix64(
                0x0123456789abcdefULL, 0xfedcba9876543210ULL,
                0x1111222233334444ULL ^ (1ULL << bit));
            CHECK(a != base, "sequence bit %u does not affect mixer", bit);
            CHECK(b != base, "target bit %u does not affect mixer", bit);
            CHECK(c != base, "entropy bit %u does not affect mixer", bit);
        }
    }

    /* Port selection is range/mask arithmetic unchanged from main.c. */
    {
        static const struct { unsigned base; unsigned mask; } blocks[] = {
            { 16384, 8191 }, { 32768, 8191 }, { 16384, 4095 },
            { 20000, 4095 }, { 40000, 15 }, { 1024, 0 }
        };
        unsigned b;
        for (b = 0; b < sizeof(blocks) / sizeof(blocks[0]); b++) {
            unsigned char seen[8192];
            unsigned unique = 0;
            unsigned sample;
            memset(seen, 0, sizeof(seen));
            for (sample = 0; sample < 50000; sample++) {
                uint64_t ck = selection_mix64(sample,
                    (uint64_t)sample * 0x9e3779b97f4a7c15ULL,
                    0x0123456789abcdefULL);
                unsigned port = blocks[b].base
                                + (unsigned)(ck & blocks[b].mask);
                CHECK(port >= blocks[b].base
                      && port <= blocks[b].base + blocks[b].mask,
                      "port %u escaped shard block %u+%u",
                      port, blocks[b].base, blocks[b].mask);
                if (blocks[b].mask != 0
                    && port - blocks[b].base < sizeof(seen)) {
                    if (!seen[port - blocks[b].base]) {
                        seen[port - blocks[b].base] = 1;
                        unique++;
                    }
                }
            }
            if (blocks[b].mask >= 4095) {
                CHECK(unique >= 4000,
                      "port selection poorly spread: %u unique of %u",
                      unique, blocks[b].mask + 1);
            }
        }
    }
}

static void
test_syn_cookie_unchanged(void)
{
    static const struct {
        unsigned ip_them;
        unsigned port_them;
        unsigned ip_me;
        unsigned port_me;
        uint64_t entropy;
        uint64_t expected;
    } vectors[] = {
        { 0x01020304u, 80, 0x0a000001u, 16384u, 0x0123456789abcdefULL,
          0xe4ea5efedabc173cULL },
        { 0x08080808u, 443, 0xc0a80102u, 32768u, 0x0123456789abcdefULL,
          0x90adf47a6eae2f39ULL },
        { 0xffffffffu, 65535, 0x00000000u, 65535u, 0xfedcba9876543210ULL,
          0xe57446e52215242cULL },
        { 0x7f000001u, 0, 0x7f000001u, 1u, 0,
          0xcd08f04a1c1a5173ULL },
    };
    unsigned i;

    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint64_t got = syn_cookie_ipv4(vectors[i].ip_them,
                                       vectors[i].port_them,
                                       vectors[i].ip_me,
                                       vectors[i].port_me,
                                       vectors[i].entropy);
        CHECK(got == vectors[i].expected,
              "SYN cookie vector %u changed: got %016llx expected %016llx",
              i, (unsigned long long)got,
              (unsigned long long)vectors[i].expected);
    }
}

int
main(void)
{
    test_packet_bytes_match_old_generator();
    test_selection_mixer();
    test_syn_cookie_unchanged();

    if (failures != 0) {
        fprintf(stderr, "RESULT: %u txopt check(s) FAILED\n", failures);
        return 1;
    }
    printf("RESULT: all txopt packets/mixer/SYN-cookie cases passed\n");
    return 0;
}
