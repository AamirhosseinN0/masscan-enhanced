#ifndef CRYPTO_SIPHASH24_H
#define CRYPTO_SIPHASH24_H
#include <stdint.h>

uint64_t
siphash24(const void *in, size_t inlen, const uint64_t key[2]);

/*
 * SipHash-2-4 of exactly 16 bytes. The four arguments are the two message
 * words and two key words after little-endian decoding, i.e. the values the
 * generic implementation obtains from U8TO64_LE for the two 8-byte blocks.
 * The result is bit-for-bit identical to siphash24() on the same 16 bytes.
 * Kept inline so callers on the TX/RX hot paths avoid an out-of-line call
 * and the compiler can schedule independent cookie hashes together.
 */
#if defined(_MSC_VER)
#define SIPHASH24_INLINE __inline
#elif defined(__GNUC__)
#define SIPHASH24_INLINE inline __attribute__((always_inline))
#else
#define SIPHASH24_INLINE inline
#endif

static SIPHASH24_INLINE uint64_t
siphash24_2x64(uint64_t in0, uint64_t in1, uint64_t key0, uint64_t key1)
{
    uint64_t v0 = 0x736f6d6570736575ULL;
    uint64_t v1 = 0x646f72616e646f6dULL;
    uint64_t v2 = 0x6c7967656e657261ULL;
    uint64_t v3 = 0x7465646279746573ULL;
    uint64_t b;

#define SIPHASH24_ROTL64(x, n) \
    ((uint64_t)(((x) << (n)) | ((x) >> (64 - (n)))))
#define SIPHASH24_ROUND do { \
    v0 += v1; v1 = SIPHASH24_ROTL64(v1, 13); v1 ^= v0; \
    v0 = SIPHASH24_ROTL64(v0, 32); \
    v2 += v3; v3 = SIPHASH24_ROTL64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = SIPHASH24_ROTL64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = SIPHASH24_ROTL64(v1, 17); v1 ^= v2; \
    v2 = SIPHASH24_ROTL64(v2, 32); \
} while (0)

    v3 ^= key1;
    v2 ^= key0;
    v1 ^= key1;
    v0 ^= key0;

    v3 ^= in0;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
    v0 ^= in0;

    v3 ^= in1;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
    v0 ^= in1;

    b = ((uint64_t)16) << 56;
    v3 ^= b;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
    v0 ^= b;

    v2 ^= 0xff;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
    SIPHASH24_ROUND;
#undef SIPHASH24_ROUND
#undef SIPHASH24_ROTL64
    return v0 ^ v1 ^ v2 ^ v3;
}
#undef SIPHASH24_INLINE

/**
 * Regression-test this module.
 * @return
 *      0 on success, a positive integer otherwise.
 */
int
siphash24_selftest(void);

#endif

