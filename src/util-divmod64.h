#ifndef UTIL_DIVMOD64_H
#define UTIL_DIVMOD64_H
#include <stdint.h>

/*
 * Exact unsigned 64-bit division/remainder by a run-time divisor, using a
 * precomputed reciprocal instead of the hardware divide instruction.
 *
 * Exactness argument: with recip = floor(2^64 / d), d > 1, the estimate
 * qhat = floor(n * recip / 2^64) satisfies qhat <= n/d (since
 * recip <= 2^64/d), and n/d - n*recip/2^64 < n/2^64 < 1 (since
 * n/d - n*recip/2^64 = n*(1/d - recip/2^64) and 0 <= 1/d - recip/2^64
 * < 1/2^64), so the true quotient minus qhat is in {0, 1}. One conditional
 * subtraction of d from the remainder (and increment of qhat) is therefore
 * exact for all n < 2^64 and d > 1.
 *
 * On compilers without unsigned __int128, divmod64() falls back to the
 * hardware % and / operators (one divide), so results are identical.
 * d == 1 is handled exactly by the fallback in all cases; d == 0 keeps
 * the original undefined/trapping behaviour of n % d.
 */
static inline uint64_t
divmod64_reciprocal(uint64_t d)
{
#if defined(__SIZEOF_INT128__)
    if (d <= 1)
        return 0;
    return (uint64_t)(((unsigned __int128)1 << 64) / d);
#else
    (void)d;
    return 0;
#endif
}

static inline uint64_t
divmod64(uint64_t n, uint64_t d, uint64_t recip, uint64_t *remainder)
{
#if defined(__SIZEOF_INT128__)
    if (d > 1) {
        uint64_t q = (uint64_t)(((unsigned __int128)n * recip) >> 64);
        uint64_t r = n - q * d;
        if (r >= d) {
            r -= d;
            q++;
        }
        *remainder = r;
        return q;
    }
#else
    (void)recip;
#endif
    *remainder = n % d;
    return n / d;
}

#endif
