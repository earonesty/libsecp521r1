#include "secp521r1.h"

#include <string.h>

enum { DER_INTEGER = 0x02, DER_SEQUENCE = 0x30, DER_LONG_ONE = 0x81 };

static int der_read_integer(uint8_t out[SECP521R1_SECKEY_BYTES], const uint8_t **input, size_t *left) {
    const uint8_t *p = *input;
    size_t size;

    if (*left < 3 || p[0] != DER_INTEGER) {
        return 0;
    }
    size = p[1];
    if (size == 0 || size > SECP521R1_SECKEY_BYTES || size > *left - 2 ||
        (p[2] & 0x80u) != 0) {
        return 0;
    }
    if (size > 1 && p[2] == 0 && (p[3] & 0x80u) == 0) {
        return 0;
    }

    memcpy(out + SECP521R1_SECKEY_BYTES - size, p + 2, size);
    *input += 2 + size;
    *left -= 2 + size;
    return 1;
}

int secp521r1_ecdsa_signature_parse_der(secp521r1_ecdsa_signature *out, const uint8_t *input, size_t length) {
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES] = {0};
    size_t header = 2, body = 0;

    if (out == NULL) {
        return 0;
    }
    if (input != NULL && length >= 8 && length <= SECP521R1_DER_SIGNATURE_MAX_BYTES &&
        input[0] == DER_SEQUENCE) {
        body = input[1];
        if (body == DER_LONG_ONE && input[2] >= 128) {
            header = 3;
            body = input[2];
        } else if (body >= 128) {
            body = 0;
        }
        if (body == length - header) {
            input += header;
            if (der_read_integer(compact, &input, &body) &&
                der_read_integer(compact + SECP521R1_SECKEY_BYTES, &input, &body) && body == 0) {
                return secp521r1_ecdsa_signature_parse_compact(out, compact);
            }
        }
    }
    memset(out, 0, sizeof(*out));
    return 0;
}

static size_t der_write_integer(uint8_t *out, const uint8_t in[SECP521R1_SECKEY_BYTES]) {
    size_t first = 0, count, sign_byte;

    /* in is a validated nonzero scalar, with seven unused high bits. */
    while (in[first] == 0) {
        ++first;
    }
    count = SECP521R1_SECKEY_BYTES - first;
    sign_byte = in[first] >> 7;
    out[0] = DER_INTEGER;
    out[1] = (uint8_t)(count + sign_byte);
    out[2] = 0;
    memcpy(out + 2 + sign_byte, in + first, count);
    return 2 + sign_byte + count;
}

int secp521r1_ecdsa_signature_serialize_der(uint8_t *out, size_t *length,
                                           const secp521r1_ecdsa_signature *signature) {
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES];
    uint8_t body[SECP521R1_DER_SIGNATURE_MAX_BYTES - 3];
    size_t capacity, body_size, header;

    if (length == NULL) {
        return 0;
    }
    capacity = *length;
    *length = 0;
    if (!secp521r1_ecdsa_signature_serialize_compact(compact, signature)) {
        return 0;
    }
    body_size = der_write_integer(body, compact);
    body_size += der_write_integer(body + body_size, compact + SECP521R1_SECKEY_BYTES);
    header = body_size >= 128 ? 3u : 2u;
    *length = header + body_size;
    if (out == NULL || capacity < *length) {
        return 0;
    }
    out[0] = DER_SEQUENCE;
    if (header == 3) {
        out[1] = DER_LONG_ONE;
    }
    out[header - 1] = (uint8_t)body_size;
    memcpy(out + header, body, body_size);
    return 1;
}
