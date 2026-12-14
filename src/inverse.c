#include "inverse.h"
#include "clear.h"

/* The batched matrices and coefficient updates follow the approach in
 * the MIT-licensed libsecp256k1 modinv implementations by Peter Dettman.
 * The number of batches uses Bernstein–Yang Theorem 11.2 at 521 bits. */
#ifdef SECP521R1_FIELD_WIDE
typedef int64_t inv_digit;
typedef uint64_t inv_word;
__extension__ typedef signed __int128 inv_sum;
__extension__ typedef unsigned __int128 inv_buffer;
enum { DIGIT_BITS = 62, BATCH_STEPS = 59, WORD_BITS = 64 };
#define INV_MAX INT64_MAX
#define INV_MIN INT64_MIN
#else
typedef int32_t inv_digit;
typedef uint32_t inv_word;
typedef int64_t inv_sum;
typedef uint64_t inv_buffer;
enum { DIGIT_BITS = 30, BATCH_STEPS = 30, WORD_BITS = 32 };
#define INV_MAX INT32_MAX
#define INV_MIN INT32_MIN
#endif

enum { SUM_BITS = 2 * WORD_BITS, MODULUS_BITS = 521, STEP_BOUND = (49 * MODULUS_BITS + 57) / 17,
       DIGITS = (MODULUS_BITS + DIGIT_BITS - 1) / DIGIT_BITS,
       DIGIT_CAPACITY = DIGITS * DIGIT_BITS, WORD_CAPACITY = LIMB_COUNT * LIMB_BITS,
       BATCHES = (STEP_BOUND + BATCH_STEPS - 1) / BATCH_STEPS };
static const inv_word digit_mask = ((inv_word)1 << DIGIT_BITS) - 1;

typedef struct {
    inv_digit digit[DIGITS];
} signed_digits;

typedef struct {
    inv_digit u, v, q, r;
} transition;

static void import_digits(signed_digits *out, const uint32_t in[LIMB_COUNT]) {
    inv_buffer bits = 0;
    unsigned available = 0, index = 0, i;

    for (i = 0; i < DIGITS; ++i) {
        while (available < DIGIT_BITS) {
            /* Only the wider destination can need a zero extension. */
            const uint32_t word = DIGIT_CAPACITY <= WORD_CAPACITY || index < LIMB_COUNT
                ? in[index] : 0;

            bits |= (inv_buffer)word << available;
            available += LIMB_BITS;
            ++index;
        }
        out->digit[i] = (inv_digit)((inv_word)bits & digit_mask);
        bits >>= DIGIT_BITS;
        available -= DIGIT_BITS;
    }
}

static void export_digits(uint32_t out[LIMB_COUNT], const signed_digits *in) {
    inv_buffer bits = 0;
    unsigned available = 0, index = 0, i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        while (available < LIMB_BITS) {
            const inv_word word = WORD_CAPACITY <= DIGIT_CAPACITY || index < DIGITS
                ? (inv_word)in->digit[index] : 0;

            bits |= (inv_buffer)word << available;
            available += DIGIT_BITS;
            ++index;
        }
        out[i] = (uint32_t)bits;
        bits >>= LIMB_BITS;
        available -= LIMB_BITS;
    }
}

static inv_digit signed_word(inv_word word) {
    return (inv_digit)(word & INV_MAX) + (inv_digit)(word >> (WORD_BITS - 1)) * INV_MIN;
}

static inv_digit negative_mask(inv_digit x) {
    return -(inv_digit)((inv_word)x >> (WORD_BITS - 1));
}

/* Divide by the radix and round toward negative infinity using unsigned
 * shifts. A negative input's unsigned representation adds 2^width. */
static inv_sum shift_sum(inv_sum x) {
    const inv_buffer bits = (inv_buffer)x;
    const inv_buffer sign = bits >> (SUM_BITS - 1);

    return (inv_sum)(bits >> DIGIT_BITS) - (inv_sum)(sign << (SUM_BITS - DIGIT_BITS));
}

static inv_digit shift_digit(inv_digit x) {
    const inv_word bits = (inv_word)x;
    const inv_word sign = bits >> (WORD_BITS - 1);

    return (inv_digit)(bits >> DIGIT_BITS) - (inv_digit)(sign << (WORD_BITS - DIGIT_BITS));
}

/* Bernstein–Yang divsteps, batched like libsecp256k1's modinv64.
 * Use -delta with delta initially one, as in Theorem 11.2. The
 * matrix is scaled to account for division by the radix after each batch. */
static inv_word divsteps(transition *out, inv_word negative_delta, inv_word f, inv_word g) {
    const inv_word scale = (inv_word)1 << (DIGIT_BITS - BATCH_STEPS);
    inv_word u = scale, v = 0, q = 0, r = scale;
    unsigned i;

    for (i = 0; i < BATCH_STEPS; ++i) {
        const volatile inv_word positive = (inv_word)0 - (negative_delta >> (WORD_BITS - 1));
        const volatile inv_word odd = (inv_word)0 - (g & 1);
        const inv_word swap = positive & odd;

        g += ((f ^ positive) - positive) & odd;
        q += ((u ^ positive) - positive) & odd;
        r += ((v ^ positive) - positive) & odd;
        negative_delta = (negative_delta ^ swap) - 1 - swap;
        f += g & swap;
        u = (u + (q & swap)) << 1;
        v = (v + (r & swap)) << 1;
        g >>= 1;
    }
    *out = (transition){signed_word(u), signed_word(v), signed_word(q), signed_word(r)};
    return negative_delta;
}

static void apply(signed_digits *a, signed_digits *b, const transition *t,
                  const signed_digits *modulus, inv_word modulus_inverse) {
    inv_sum first = (inv_sum)t->u * a->digit[0] + (inv_sum)t->v * b->digit[0];
    inv_sum second = (inv_sum)t->q * a->digit[0] + (inv_sum)t->r * b->digit[0];
    inv_digit m1 = 0, m2 = 0;
    unsigned i;

    if (modulus != NULL) {
        const inv_digit a_negative = negative_mask(a->digit[DIGITS - 1]);
        const inv_digit b_negative = negative_mask(b->digit[DIGITS - 1]);

        /* Add modulus multiples to make both low digits zero. Choose
         * each correction relative to the negative input coefficients
         * to keep the updated representatives in (-2m,m). */
        m1 = (t->u & a_negative) + (t->v & b_negative);
        m2 = (t->q & a_negative) + (t->r & b_negative);
        m1 -= (inv_digit)((modulus_inverse * (inv_word)first + (inv_word)m1) & digit_mask);
        m2 -= (inv_digit)((modulus_inverse * (inv_word)second + (inv_word)m2) & digit_mask);
        first += (inv_sum)modulus->digit[0] * m1;
        second += (inv_sum)modulus->digit[0] * m2;
    }
    for (i = 1; i < DIGITS; ++i) {
        const inv_digit ai = a->digit[i], bi = b->digit[i];

        first = shift_sum(first) + (inv_sum)t->u * ai + (inv_sum)t->v * bi;
        second = shift_sum(second) + (inv_sum)t->q * ai + (inv_sum)t->r * bi;
        if (modulus != NULL) {
            first += (inv_sum)modulus->digit[i] * m1;
            second += (inv_sum)modulus->digit[i] * m2;
        }
        a->digit[i - 1] = (inv_digit)((inv_word)first & digit_mask);
        b->digit[i - 1] = (inv_digit)((inv_word)second & digit_mask);
    }
    a->digit[DIGITS - 1] = (inv_digit)shift_sum(first);
    b->digit[DIGITS - 1] = (inv_digit)shift_sum(second);
}

static void normalize(signed_digits *out, const signed_digits *modulus, inv_digit gcd_top) {
    volatile inv_digit negate = negative_mask(gcd_top);
    unsigned pass, i;

    for (pass = 0; pass < 2; ++pass) {
        const volatile inv_digit add = negative_mask(out->digit[DIGITS - 1]);
        inv_digit carry = 0;

        for (i = 0; i < DIGITS; ++i) {
            inv_digit digit = out->digit[i] + (modulus->digit[i] & add);

            if (pass == 0) {
                digit = (digit ^ negate) - negate;
            }
            digit += carry;
            carry = shift_digit(digit);
            out->digit[i] = i == DIGITS - 1 ? digit : (inv_digit)((inv_word)digit & digit_mask);
        }
    }
}

void inverse_fixed(uint32_t out[LIMB_COUNT], const uint32_t in[LIMB_COUNT],
                  const uint32_t modulus[LIMB_COUNT], uint64_t modulus_inverse) {
    signed_digits m, f, g, d = {{0}}, e = {{1}};
    transition matrix;
    inv_word negative_delta = (inv_word)0 - 1;
    unsigned i;

    import_digits(&m, modulus);
    f = m;
    import_digits(&g, in);
    for (i = 0; i < BATCHES; ++i) {
        negative_delta = divsteps(&matrix, negative_delta, (inv_word)f.digit[0], (inv_word)g.digit[0]);
        apply(&f, &g, &matrix, NULL, 0);
        apply(&d, &e, &matrix, &m, (inv_word)modulus_inverse);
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
