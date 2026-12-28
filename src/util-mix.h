#ifndef UTIL_MIX_H
#define UTIL_MIX_H
#include <stdint.h>

/*
 * Fast non-cryptographic 64-bit mixer for selecting a source IP/port inside
 * the configured range. This is not a security primitive and must never be
 * used for, or substituted for, the SipHash SYN-cookie calculation.
 *
 * The finalizer is the SplitMix64 finalizer. Mixing both sequence and target
 * (all 64 bits of each) lets every probe choose its source port independently
 * of the target order, while remaining deterministic for a given entropy.
 */
static inline uint64_t
selection_mix64(uint64_t sequence, uint64_t target, uint64_t entropy)
{
    uint64_t x = entropy + 0x9e3779b97f4a7c15ULL;

    x ^= sequence + 0x9e3779b97f4a7c15ULL + (x << 6) + (x >> 2);
    x ^= target + 0x9e3779b97f4a7c15ULL + (x << 6) + (x >> 2);
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

#endif
