#include "field.h"

#include "bench.h"

typedef void (*square_op)(fe *, const fe *);

static void multiply_self(fe *out, const fe *a) {
    fe_mul(out, a, a);
}

static double run(fe *out, unsigned long iterations, square_op operation) {
    unsigned long i;
    clock_t start, stop;

    *out = (fe){{3}};
    start = clock();
    for (i = 0; i < iterations; ++i) {
        operation(out, out);
    }
    stop = clock();
    return 1e9 * bench_seconds_per_op(start, stop, iterations);
}

int main(int argc, char **argv) {
    const unsigned long iterations = bench_iterations(argc, argv, 1000000ul);
    fe square, product;
    unsigned sample;

    printf("Iterations per sample: %lu\n", iterations);
    puts("Sample  Generic mul (ns/op)  Square (ns/op)  Ratio");
    for (sample = 1; sample <= 5; ++sample) {
        double generic_ns, square_ns;
        if (sample % 2u) {
            generic_ns = run(&product, iterations, multiply_self);
            square_ns = run(&square, iterations, fe_square);
        } else {
            square_ns = run(&square, iterations, fe_square);
            generic_ns = run(&product, iterations, multiply_self);
        }
        if (!fe_equal(&square, &product)) {
            fputs("Square and multiplication disagree\n", stderr);
            return EXIT_FAILURE;
        }
        printf("%6u %19.1f %15.1f %6.2fx\n", sample, generic_ns, square_ns, generic_ns / square_ns);
    }
    return EXIT_SUCCESS;
}
