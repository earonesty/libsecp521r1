#include "inverse_wide.h"
#include "clear.h"

/* The fixed-size matrix and coefficient updates follow the approach in
 * Peter Dettman's MIT-licensed libsecp256k1 modinv64 implementation.
 * The number of batches uses Bernstein–Yang Theorem 11.2 at 521 bits. */
__extension__ typedef signed __int128 int128;

typedef char require_arithmetic_shift[
    ((int128)-1 >> 62) == -1 && ((int64_t)-1 >> 62) == -1 ? 1 : -1];

enum { DIGIT_BITS = 62, DIGITS = 9, BATCH_STEPS = 59,
       MODULUS_BITS = 521, STEP_BOUND = (49 * MODULUS_BITS + 57) / 17,
       BATCHES = (STEP_BOUND + BATCH_STEPS - 1) / BATCH_STEPS };
static const uint64_t digit_mask = (UINT64_C(1) << DIGIT_BITS) - 1;

typedef struct {
    int64_t digit[DIGITS];
} signed_digits;

typedef struct {
    int64_t u, v, q, r;
} transition;

static void import_digits(signed_digits *out, const uint32_t in[LIMB_COUNT]) {
    uint64_t prev = 0;
    unsigned i;

    for (i = 0; i < DIGITS; ++i) {
        const uint64_t word = in[2 * i] |
            (i < DIGITS - 1 ? (uint64_t)in[2 * i + 1] << LIMB_BITS : 0);
        const unsigned shift = 2 * i;
        const uint64_t overlap = i == 0 ? 0 : prev >> (64 - shift);

        out->digit[i] = (int64_t)(((word << shift) | overlap) & digit_mask);
        prev = word;
    }
}

static void export_digits(uint32_t out[LIMB_COUNT], const signed_digits *in) {
    unsigned i;

    for (i = 0; i < DIGITS - 1; ++i) {
        const unsigned shift = 2 * i;
        const uint64_t word = ((uint64_t)in->digit[i] >> shift) |
            ((uint64_t)in->digit[i + 1] << (DIGIT_BITS - shift));

        out[2 * i] = (uint32_t)word;
        out[2 * i + 1] = (uint32_t)(word >> LIMB_BITS);
    }
    out[LIMB_COUNT - 1] = (uint32_t)((uint64_t)in->digit[DIGITS - 1] >> (2 * (DIGITS - 1)));
}

static int64_t signed64(uint64_t word) {
    return (int64_t)(word & INT64_MAX) + (int64_t)(word >> 63) * INT64_MIN;
}

static int64_t negative_mask(int64_t x) {
    return -(int64_t)((uint64_t)x >> 63);
}

/* Bernstein–Yang divsteps, batched like libsecp256k1's modinv64.
 * Use -delta with delta initially one, as in Theorem 11.2. The
 * matrix starts at 8I to account for division by 2^62 after 59 steps. */
static uint64_t divsteps(transition *out, uint64_t negative_delta, uint64_t f, uint64_t g) {
    uint64_t u = 8, v = 0, q = 0, r = 8;
    unsigned i;

    for (i = 0; i < BATCH_STEPS; ++i) {
        const volatile uint64_t positive = (uint64_t)0 - (negative_delta >> 63);
        const volatile uint64_t odd = (uint64_t)0 - (g & 1);
        const uint64_t swap = positive & odd;

        g += ((f ^ positive) - positive) & odd;
        q += ((u ^ positive) - positive) & odd;
        r += ((v ^ positive) - positive) & odd;
        negative_delta = (negative_delta ^ swap) - 1 - swap;
        f += g & swap;
        u = (u + (q & swap)) << 1;
        v = (v + (r & swap)) << 1;
        g >>= 1;
    }
    *out = (transition){signed64(u), signed64(v), signed64(q), signed64(r)};
    return negative_delta;
}

static void apply(signed_digits *a, signed_digits *b, const transition *t,
                  const signed_digits *modulus, uint64_t modulus_inverse) {
    int128 first = (int128)t->u * a->digit[0] + (int128)t->v * b->digit[0];
    int128 second = (int128)t->q * a->digit[0] + (int128)t->r * b->digit[0];
    int64_t m1 = 0, m2 = 0;
    unsigned i;

    if (modulus != NULL) {
        const int64_t a_negative = negative_mask(a->digit[DIGITS - 1]);
        const int64_t b_negative = negative_mask(b->digit[DIGITS - 1]);

        /* Add modulus multiples to make both low digits zero. Choose
         * each correction relative to the negative input coefficients
         * to keep the updated representatives in (-2m,m). */
        m1 = (t->u & a_negative) + (t->v & b_negative);
        m2 = (t->q & a_negative) + (t->r & b_negative);
        m1 -= (int64_t)((modulus_inverse * (uint64_t)first + (uint64_t)m1) & digit_mask);
        m2 -= (int64_t)((modulus_inverse * (uint64_t)second + (uint64_t)m2) & digit_mask);
        first += (int128)modulus->digit[0] * m1;
        second += (int128)modulus->digit[0] * m2;
    }
    for (i = 1; i < DIGITS; ++i) {
        const int64_t ai = a->digit[i], bi = b->digit[i];

        first = (first >> DIGIT_BITS) + (int128)t->u * ai + (int128)t->v * bi;
        second = (second >> DIGIT_BITS) + (int128)t->q * ai + (int128)t->r * bi;
        if (modulus != NULL) {
            first += (int128)modulus->digit[i] * m1;
            second += (int128)modulus->digit[i] * m2;
        }
        a->digit[i - 1] = (int64_t)((uint64_t)first & digit_mask);
        b->digit[i - 1] = (int64_t)((uint64_t)second & digit_mask);
    }
    a->digit[DIGITS - 1] = (int64_t)(first >> DIGIT_BITS);
    b->digit[DIGITS - 1] = (int64_t)(second >> DIGIT_BITS);
}

static void normalize(signed_digits *out, const signed_digits *modulus, int64_t gcd_top) {
    volatile int64_t negate = negative_mask(gcd_top);
    unsigned pass, i;

    for (pass = 0; pass < 2; ++pass) {
        const volatile int64_t add = negative_mask(out->digit[DIGITS - 1]);
        int64_t carry = 0;

        for (i = 0; i < DIGITS; ++i) {
            int64_t digit = out->digit[i] + (modulus->digit[i] & add);

            if (pass == 0) {
                digit = (digit ^ negate) - negate;
            }
            digit += carry;
            carry = digit >> DIGIT_BITS;
            out->digit[i] = i == DIGITS - 1 ? digit : (int64_t)((uint64_t)digit & digit_mask);
        }
    }
}

void inverse_wide(uint32_t out[LIMB_COUNT], const uint32_t in[LIMB_COUNT],
                  const uint32_t modulus[LIMB_COUNT], uint64_t modulus_inverse) {
    signed_digits m, f, g, d = {{0}}, e = {{1}};
    transition matrix;
    uint64_t negative_delta = UINT64_MAX;
    unsigned i;

    import_digits(&m, modulus);
    f = m;
    import_digits(&g, in);
    for (i = 0; i < BATCHES; ++i) {
        negative_delta = divsteps(&matrix, negative_delta, (uint64_t)f.digit[0], (uint64_t)g.digit[0]);
        apply(&f, &g, &matrix, NULL, 0);
        apply(&d, &e, &matrix, &m, modulus_inverse);
    }
    normalize(&d, &m, f.digit[DIGITS - 1]);
    export_digits(out, &d);
    secure_clear(&d, sizeof(d));
    secure_clear(&e, sizeof(e));
    secure_clear(&f, sizeof(f));
    secure_clear(&g, sizeof(g));
    secure_clear(&matrix, sizeof(matrix));
    secure_clear(&negative_delta, sizeof(negative_delta));
}
