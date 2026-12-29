/*
    Regression tests for the P2 exact hash optimizations.

    Verified here:
    - blackrock_shuffle() produces the same golden digest as the original
      division-based implementation across small, medium, and large ranges,
      multiple seeds, and odd/even round counts;
    - BlackRock remains a permutation and unshuffle() still reverses it;
    - the inline fixed-length SipHash-2-4 matches the generic function for
      arbitrary 16-byte message/key words and the standard vector;
    - IPv4 SYN cookies match the generic SipHash path and the original
      golden digest for 200,000 deterministic inputs.

    Run through scripts/test-p2opt.sh.
*/
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto-blackrock.h"
#include "crypto-siphash24.h"
#include "syn-cookie.h"

#define EXPECTED_BLACKROCK_DIGEST 0xe4bf101433817f69ULL
#define EXPECTED_COOKIE_DIGEST 0x75a549821e40be7bULL
#define EXPECTED_SIPHASH16_VECTOR 0x3f2acc7f57c29bdbULL

static unsigned failures;

#define CHECK(condition, ...) do {                                      \
    if (!(condition)) {                                                 \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
        fprintf(stderr, __VA_ARGS__);                                   \
        fprintf(stderr, "\n");                                          \
        failures++;                                                     \
    }                                                                   \
} while (0)

static uint64_t digest_state;

static void
digest_init(void)
{
    digest_state = 1469598103934665603ULL;
}

static void
digest_u64(uint64_t value)
{
    unsigned i;
    for (i = 0; i < 8; i++) {
        digest_state ^= (unsigned char)(value >> (i * 8));
        digest_state *= 1099511628211ULL;
    }
}

static uint64_t
splitmix64(uint64_t *state)
{
    uint64_t z;
    *state += 0x9e3779b97f4a7c15ULL;
    z = *state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void
test_blackrock_golden_digest(void)
{
    static const uint64_t ranges[] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 97, 255, 256, 1000, 1001,
        4096, 65535, 65536, 16777216ULL, 16777216000ULL,
        1099511627775ULL
    };
    static const uint64_t seeds[] = {
        0, 1, 0x0123456789abcdefULL, 0xfedcba9876543210ULL
    };
    static const unsigned rounds[] = { 1, 2, 3, 4, 14, 15 };
    unsigned ri, si, qi;

    digest_init();
    for (ri = 0; ri < sizeof(ranges) / sizeof(ranges[0]); ri++) {
        for (si = 0; si < sizeof(seeds) / sizeof(seeds[0]); si++) {
            for (qi = 0; qi < sizeof(rounds) / sizeof(rounds[0]); qi++) {
                struct BlackRock br;
                uint64_t range = ranges[ri];
                uint64_t count = range <= 4096 ? range : 4096;
                uint64_t j;

                blackrock_init(&br, range, seeds[si], rounds[qi]);
                for (j = 0; j < count; j++) {
                    uint64_t index = range <= 4096
                        ? j
                        : (j * 0x9e3779b97f4a7c15ULL) % range;
                    digest_u64(blackrock_shuffle(&br, index));
                }
            }
        }
    }
    CHECK(digest_state == EXPECTED_BLACKROCK_DIGEST,
          "BlackRock gold digest %016llx != expected %016llx",
          (unsigned long long)digest_state,
          (unsigned long long)EXPECTED_BLACKROCK_DIGEST);
}

static void
test_blackrock_permutation(void)
{
    static const uint64_t ranges[] = {
        1, 2, 3, 4, 5, 6, 7, 10, 97, 255, 1000, 1001, 4096
    };
    unsigned ri;

    for (ri = 0; ri < sizeof(ranges) / sizeof(ranges[0]); ri++) {
        uint64_t range = ranges[ri];
        struct BlackRock br;
        unsigned char *seen = (unsigned char *)calloc((size_t)range, 1);
        uint64_t i;

        CHECK(seen != NULL, "calloc failed for range %llu",
              (unsigned long long)range);
        if (seen == NULL)
            continue;
        blackrock_init(&br, range, 0x0123456789abcdefULL, 14);
        for (i = 0; i < range; i++) {
            uint64_t out = blackrock_shuffle(&br, i);
            CHECK(out < range, "range %llu input %llu -> out %llu escaped",
                  (unsigned long long)range, (unsigned long long)i,
                  (unsigned long long)out);
            if (out < range) {
                CHECK(seen[out] == 0,
                      "range %llu duplicate output %llu",
                      (unsigned long long)range, (unsigned long long)out);
                seen[out] = 1;
            }
            CHECK(blackrock_unshuffle(&br, out) == i,
                  "range %llu unshuffle(%llu) != %llu",
                  (unsigned long long)range, (unsigned long long)out,
                  (unsigned long long)i);
        }
        free(seen);
    }
}

static void
bytes_from_u64_le(unsigned char *out, uint64_t value)
{
    unsigned i;
    for (i = 0; i < 8; i++)
        out[i] = (unsigned char)(value >> (i * 8));
}

static void
test_siphash_fixed_length(void)
{
    uint64_t state = 0x0123456789abcdefULL;
    unsigned i;

    CHECK(siphash24_2x64(0x0706050403020100ULL,
                         0x0f0e0d0c0b0a0908ULL,
                         0x0706050403020100ULL,
                         0x0f0e0d0c0b0a0908ULL)
          == EXPECTED_SIPHASH16_VECTOR,
          "standard 16-byte SipHash vector mismatch");

    for (i = 0; i < 100000; i++) {
        uint64_t m0 = splitmix64(&state);
        uint64_t m1 = splitmix64(&state);
        uint64_t k0 = splitmix64(&state);
        uint64_t k1 = splitmix64(&state);
        unsigned char input[16], key_bytes[16];
        uint64_t key[2];
        uint64_t expected;

        bytes_from_u64_le(input, m0);
        bytes_from_u64_le(input + 8, m1);
        bytes_from_u64_le(key_bytes, k0);
        bytes_from_u64_le(key_bytes + 8, k1);
        memcpy(key, key_bytes, sizeof(key));
        expected = siphash24(input, sizeof(input), key);
        CHECK(siphash24_2x64(m0, m1, k0, k1) == expected,
              "SipHash-16 word case %u differs from generic", i);
    }
}

static void
test_cookie_matches_generic(void)
{
    uint64_t state = 0x0123456789abcdefULL;
    unsigned i;

    digest_init();
    for (i = 0; i < 200000; i++) {
        uint64_t a = splitmix64(&state);
        uint64_t b = splitmix64(&state);
        uint64_t c = splitmix64(&state);
        unsigned ip_them = (unsigned)a;
        unsigned port_them = (unsigned)(a >> 32);
        unsigned ip_me = (unsigned)b;
        unsigned port_me = (unsigned)(b >> 32);
        unsigned data[4];
        uint64_t key[2];
        uint64_t expected;
        uint64_t got;

        data[0] = ip_them;
        data[1] = port_them;
        data[2] = ip_me;
        data[3] = port_me;
        key[0] = c;
        key[1] = c;
        expected = siphash24(data, sizeof(data), key);
        got = syn_cookie_ipv4(ip_them, port_them, ip_me, port_me, c);
        CHECK(got == expected,
              "SYN cookie case %u differs from generic SipHash", i);
        digest_u64(got);
    }
#if defined(_WIN32) || (defined(__BYTE_ORDER__) \
    && defined(__ORDER_LITTLE_ENDIAN__) \
    && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    CHECK(digest_state == EXPECTED_COOKIE_DIGEST,
          "SYN cookie gold digest %016llx != expected %016llx",
          (unsigned long long)digest_state,
          (unsigned long long)EXPECTED_COOKIE_DIGEST);
#endif
}

int
main(void)
{
    test_blackrock_golden_digest();
    test_blackrock_permutation();
    test_siphash_fixed_length();
    test_cookie_matches_generic();

    if (failures != 0) {
        fprintf(stderr, "RESULT: %u P2 optimization check(s) FAILED\n",
                failures);
        return 1;
    }
    printf("RESULT: BlackRock exact outputs/permutation and SipHash/SYN-cookie equality passed\n");
    return 0;
}
