#include "scalar.h"

#include "bench.h"

enum { CASES = 16, SAMPLES = 5 };
typedef void (*inverse_op)(scalar *, const scalar *);

static double run(scalar *out, const scalar inputs[CASES], unsigned long iterations, inverse_op operation) {
    unsigned long i;
    const clock_t start = clock();
    clock_t stop;

    for (i = 0; i < iterations; ++i) {
        operation(out, &inputs[i % CASES]);
    }
    stop = clock();
    return 1e6 * bench_seconds_per_op(start, stop, iterations);
}

int main(int argc, char **argv) {
    const unsigned long iterations = bench_iterations(argc, argv, 1000ul);
    scalar inputs[CASES], fixed, variable;
    unsigned sample, i, j;

    for (i = 0; i < CASES; ++i) {
        uint8_t encoded[SCALAR_BYTES];

        for (j = 0; j < sizeof(encoded); ++j) {
            encoded[j] = (uint8_t)(31u * j + 71u * i);
        }
        scalar_decode_reduce(&inputs[i], encoded);
        scalar_inverse(&fixed, &inputs[i]);
        scalar_inverse_binary_var(&variable, &inputs[i]);
        if (!scalar_equal(&fixed, &variable)) {
            fputs("Inversion results disagree\n", stderr);
            return EXIT_FAILURE;
        }
    }
    printf("Iterations per sample: %lu\n", iterations);
    puts("Sample  Fixed schedule (us/op)  Binary GCD (us/op)  Ratio");
    for (sample = 1; sample <= SAMPLES; ++sample) {
        double fixed_us, variable_us;

        if (sample % 2u) {
            fixed_us = run(&fixed, inputs, iterations, scalar_inverse);
            variable_us = run(&variable, inputs, iterations, scalar_inverse_binary_var);
        } else {
            variable_us = run(&variable, inputs, iterations, scalar_inverse_binary_var);
            fixed_us = run(&fixed, inputs, iterations, scalar_inverse);
        }
        if (!scalar_equal(&fixed, &variable)) {
            fputs("Inversion results disagree\n", stderr);
            return EXIT_FAILURE;
        }
        printf("%6u %22.1f %19.1f %6.2fx\n", sample, fixed_us, variable_us, fixed_us / variable_us);
    }
    return EXIT_SUCCESS;
}
