#!/bin/sh
# Confirm hardware features before Valgrind substitutes its emulated CPUID.
probe=$1
shift
"$probe" --native-available
status=$?
if [ "$status" -eq 77 ]; then
    echo "BMI2/ADX host support unavailable; skipping native Memcheck case"
fi
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
exec "$@"
