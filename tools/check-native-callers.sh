#!/usr/bin/env bash
set -euo pipefail

echo "Checking both scalar encoders"
for backend in portable wide; do
    options=()
    if [[ "$backend" == wide ]]; then
        options=(-DSECP521R1_WIDE_SCALAR)
    fi
    cbmc "${options[@]}" tests/native_encoding.c --function check_encoding_bounds \
        --unwind 85 --unwinding-assertions --drop-unused-functions --slice-formula --verbosity 4
done

for harness in check_plain_digits check_blinded_digits; do
    echo "Checking $harness"
    cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM tests/native_digits.c \
        --function "$harness" --unwind 146 --unwinding-assertions \
        --drop-unused-functions --slice-formula --verbosity 4
done

echo "Checking check_prepare"
cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM tests/native_prepare.c \
    --function check_prepare --unwind 20 --unwinding-assertions \
    --drop-unused-functions --slice-formula --verbosity 4

for harness in check_first_entry check_first_sign; do
    echo "Checking $harness"
    cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM \
        tests/native_wrappers.c src/field.c src/field_wide.c \
        --function "$harness" --unwind 148 --unwinding-assertions \
        --drop-unused-functions --slice-formula --verbosity 4
done
