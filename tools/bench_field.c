#include "field.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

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
    if (start == (clock_t)-1 || stop == (clock_t)-1 || stop <= start) {
        fputs("CPU timer unavailable or iteration count too low\n", stderr);
        exit(EXIT_FAILURE);
    }
    return 1e9 * ((double)stop - (double)start) / CLOCKS_PER_SEC / (double)iterations;
}

int main(int argc, char **argv) {
    unsigned long iterations = 1000000ul;
    fe square, product;
    unsigned sample;

    if (argc > 2) {
        fprintf(stderr, "Usage: %s [iterations]\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (argc == 2) {
        char *end;
        errno = 0;
        iterations = strtoul(argv[1], &end, 10);
        if (argv[1][0] < '1' || argv[1][0] > '9' || *end != '\0' || errno != 0) {
            fputs("Iterations must be a positive decimal integer\n", stderr);
            return EXIT_FAILURE;
        }
    }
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
