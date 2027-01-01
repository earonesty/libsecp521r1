#!/usr/bin/env bash
set -euo pipefail

for harness in check_portable_pack check_portable_unpack check_portable_reduction check_scalar_reduction; do
    echo "Checking $harness"
    cbmc tests/reduction_contracts.c --function "$harness" --unwind 20 \
        --unwinding-assertions --drop-unused-functions --verbosity 4
done

echo "Checking check_wide_reduction"
cbmc -DSECP521R1_FIELD_WIDE tests/wide_reduction.c --function check_wide_reduction \
    --unwind 20 --unwinding-assertions --drop-unused-functions --verbosity 4

check_field() {
    local harness=$1
    shift
    echo "Checking $harness $*"
    cbmc "$@" tests/field_products.c --function "$harness" --unwind 23 \
        --unwinding-assertions --drop-unused-functions --slice-formula --verbosity 4
}

for harness in check_field_product check_field_square; do
    check_field "$harness"
    check_field "$harness" -DSECP521R1_FIELD_WIDE
done
check_field check_wide_sums -DSECP521R1_FIELD_WIDE

for harness in check_pack check_inverse check_double check_select; do
    echo "Checking $harness"
    cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM \
        tests/native_wrappers.c src/field.c src/field_wide.c \
        --function "$harness" --unwind 20 --unwinding-assertions \
        --drop-unused-functions --verbosity 4
done

echo "Checking check_prefix"
cbmc -DSECP521R1_FIELD_WIDE -DSECP521R1_X86_64_ASM tests/native_prefix.c \
    --function check_prefix --unwind 146 --unwinding-assertions \
    --drop-unused-functions --slice-formula --verbosity 7
