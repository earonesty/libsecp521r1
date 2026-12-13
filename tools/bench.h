#ifndef SECP521R1_BENCH_H
#define SECP521R1_BENCH_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static unsigned long bench_iterations(int argc, char **argv, unsigned long fallback) {
    unsigned long iterations;
    char *end;

    if (argc == 1) {
        return fallback;
    }
    if (argc != 2) {
        fprintf(stderr, "Usage: %s [iterations]\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    errno = 0;
    iterations = strtoul(argv[1], &end, 10);
    if (argv[1][0] < '1' || argv[1][0] > '9' || *end != '\0' || errno != 0) {
        fputs("Iterations must be a positive decimal integer\n", stderr);
        exit(EXIT_FAILURE);
    }
    return iterations;
}

static double bench_seconds_per_op(clock_t start, clock_t stop, unsigned long iterations) {
    if (start == (clock_t)-1 || stop == (clock_t)-1 || stop <= start) {
        fputs("CPU timer unavailable or iteration count too low\n", stderr);
        exit(EXIT_FAILURE);
    }
    return ((double)stop - (double)start) / CLOCKS_PER_SEC / (double)iterations;
}

#endif
