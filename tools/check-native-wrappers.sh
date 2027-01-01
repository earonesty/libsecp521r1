#!/usr/bin/env bash
set -euo pipefail

for harness in check_pack check_inverse check_double check_select; do
    echo "Checking $harness"
    cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM \
        tests/native_wrappers.c src/field.c src/field_wide.c \
        --function "$harness" --unwind 20 --unwinding-assertions \
        --drop-unused-functions --verbosity 4
done
