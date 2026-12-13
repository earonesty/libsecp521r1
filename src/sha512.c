#include "sha512.h"
#include "clear.h"

#include <string.h>

/* SHA-512 initial state and round constants from FIPS 180-4. */
static const uint64_t initial[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};
static const uint64_t round_constants[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint64_t load_be64(const uint8_t *in) {
    uint64_t word = 0;
    unsigned i;

    for (i = 0; i < 8; ++i) {
        word = (word << 8) | in[i];
    }
    return word;
}

static void store_be64(uint8_t *out, uint64_t word) {
    unsigned i;

    for (i = 0; i < 8; ++i) {
        out[i] = (uint8_t)(word >> (8 * (7 - i)));
    }
}

static uint64_t rotr(uint64_t word, unsigned count) {
    return (word >> count) | (word << (64 - count));
}

static void sha512_compress(uint64_t state[8], const uint8_t *block) {
    uint64_t w[16], a, b, c, d, e, f, g, h;
    unsigned i;

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (i = 0; i < 16; ++i) {
        w[i] = load_be64(block + 8 * i);
    }
    for (i = 0; i < 80; ++i) {
        const unsigned slot = i % 16;
        const uint64_t choose = (e & f) ^ (~e & g);
        const uint64_t majority = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t sum_a = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const uint64_t sum_e = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        uint64_t t1, t2;

        if (i >= 16) {
            const uint64_t x = w[(slot + 1) % 16];
            const uint64_t y = w[(slot + 14) % 16];
            const uint64_t sigma0 = rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
            const uint64_t sigma1 = rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6);

            w[slot] += sigma0 + w[(slot + 9) % 16] + sigma1;
        }
        t1 = h + sum_e + choose + round_constants[i] + w[slot];
        t2 = sum_a + majority;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    secure_clear(w, sizeof(w));
}

void sha512_init(sha512 *ctx) {
    *ctx = (sha512){{0}, 0, 0, {0}};
    memcpy(ctx->state, initial, sizeof(initial));
}

void sha512_update(sha512 *ctx, const uint8_t *data, size_t length) {
    size_t used = (size_t)(ctx->byte_count_low % SHA512_BLOCK_BYTES);
    const uint64_t low = ctx->byte_count_low;

    if (length == 0) {
        return;
    }
    ctx->byte_count_low += (uint64_t)length;
    ctx->byte_count_high += (uint64_t)(ctx->byte_count_low < low);
    if (used != 0) {
        const size_t remaining = SHA512_BLOCK_BYTES - used;
        const size_t count = length < remaining ? length : remaining;

        memcpy(ctx->block + used, data, count);
        used += count;
        if (used != SHA512_BLOCK_BYTES) {
            return;
        }
        sha512_compress(ctx->state, ctx->block);
        data += count;
        length -= count;
    }
    while (length >= SHA512_BLOCK_BYTES) {
        sha512_compress(ctx->state, data);
        data += SHA512_BLOCK_BYTES;
        length -= SHA512_BLOCK_BYTES;
    }
    memcpy(ctx->block, data, length);
}

void sha512_final(sha512 *ctx, uint8_t out[SHA512_BYTES]) {
    const uint64_t bits_low = ctx->byte_count_low << 3;
    const uint64_t bits_high = (ctx->byte_count_high << 3) | (ctx->byte_count_low >> 61);
    const size_t length_offset = SHA512_BLOCK_BYTES - 16;
    size_t used = (size_t)(ctx->byte_count_low % SHA512_BLOCK_BYTES);
    unsigned i;

    ctx->block[used++] = 0x80;
    if (used > length_offset) {
        memset(ctx->block + used, 0, SHA512_BLOCK_BYTES - used);
        sha512_compress(ctx->state, ctx->block);
        used = 0;
    }
    memset(ctx->block + used, 0, length_offset - used);
    store_be64(ctx->block + length_offset, bits_high);
    store_be64(ctx->block + length_offset + 8, bits_low);
    sha512_compress(ctx->state, ctx->block);
    for (i = 0; i < 8; ++i) {
        store_be64(out + 8 * i, ctx->state[i]);
    }
    secure_clear(ctx, sizeof(*ctx));
}

void hmac_sha512_init(hmac_sha512 *ctx, const uint8_t *key, size_t length) {
    uint8_t padded[SHA512_BLOCK_BYTES] = {0};
    unsigned i;

    sha512_init(&ctx->inner);
    sha512_init(&ctx->outer);
    if (length > SHA512_BLOCK_BYTES) {
        sha512_update(&ctx->inner, key, length);
        sha512_final(&ctx->inner, padded);
        sha512_init(&ctx->inner);
    } else if (length != 0) {
        memcpy(padded, key, length);
    }
    for (i = 0; i < sizeof(padded); ++i) {
        padded[i] ^= 0x36u;
    }
    sha512_update(&ctx->inner, padded, sizeof(padded));
    for (i = 0; i < sizeof(padded); ++i) {
        padded[i] ^= 0x36u ^ 0x5cu;
    }
    sha512_update(&ctx->outer, padded, sizeof(padded));
    secure_clear(padded, sizeof(padded));
}

void hmac_sha512_update(hmac_sha512 *ctx, const uint8_t *data, size_t length) {
    sha512_update(&ctx->inner, data, length);
}

void hmac_sha512_final(hmac_sha512 *ctx, uint8_t out[SHA512_BYTES]) {
    uint8_t inner_hash[SHA512_BYTES];

    sha512_final(&ctx->inner, inner_hash);
    sha512_update(&ctx->outer, inner_hash, sizeof(inner_hash));
    sha512_final(&ctx->outer, out);
    secure_clear(inner_hash, sizeof(inner_hash));
}
