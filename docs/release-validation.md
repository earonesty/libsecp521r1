# Release validation

The [security policy](../SECURITY.md#release-threat-model-and-evidence)
defines the threat model and declassification boundaries. Collect evidence
against the exact release candidate and intended compiler flags. Keep
the production binary identity alongside the checks. Any change to the
compiler, optimization, LTO, or selected implementation requires new
evidence for that configuration.

## Sustained sanitizer campaigns

The regular PR smoke suite retains its fixed seed and run budgets.
The [scheduled fuzz workflow](../.github/workflows/fuzz.yml) adds a weekly
and manually triggered campaign for each of the portable C, wide C, and
wide x86-64 assembly builds. Each independently cached target corpus is
replayed before two five-minute campaigns with separate seeds. The cache
is updated only after success; logs, corpus, and any crash inputs are
available as run artifacts, with the workflow attempt in each artifact name.
The workflow reports libFuzzer's initial and final coverage counters and
corpus growth. Cache eviction starts a fresh
corpus from the checked-in test vectors and operation seeds.

The operations harness checks public-key derivation, ECDH and signatures
against OpenSSL, including scalar validity and x-only tweak arithmetic.
It also exercises context allocation, clone, reseed, reset, and destruction,
ECDH output aliasing, callback failure, guard bytes, and clearing. The
native sanitizer build instruments the C wrappers. Handwritten assembly
itself is not instrumented by ASan or UBSan. The separate native dispatch
and differential checks below supplement sanitizer coverage. The native
guard-page test places exact assembly input and output buffers at both
edges of inaccessible pages and compares separate and in-place calls
against known answers or OpenSSL. Native point checks require BMI2 and ADX. This catches boundary-crossing
loads and stores, and the matching Memcheck test marks the unused mapping inaccessible
and examines memory accesses with secret operands.

Reproduce the native campaign locally with Clang and OpenSSL 3 development
headers. Select portable C with `-DSECP521R1_FIELD_BACKEND=portable
-DSECP521R1_X86_64_ASM=OFF`, and wide C with
`-DSECP521R1_FIELD_BACKEND=wide -DSECP521R1_X86_64_ASM=OFF`.

```sh
CC=clang cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug \
  -DSECP521R1_FUZZ_TESTS=ON -DSECP521R1_FIELD_BACKEND=wide -DSECP521R1_X86_64_ASM=ON
cmake --build build-fuzz --parallel
mkdir -p crashes
python3 tools/fuzz-encodings.py build-fuzz/fuzz_operations --operations \
  --corpus corpus-operations -max_len=229 -seed=521 -runs=0
python3 tools/fuzz-encodings.py build-fuzz/fuzz_operations --operations \
  --corpus corpus-operations -max_len=229 -seed=521 -max_total_time=300 \
  -artifact_prefix="$PWD/crashes/"
```

Repeat with seed 602 and with the encoding target, omitting
`--operations` and `-max_len=229`. To reproduce a specific failure, invoke
the corresponding fuzzer binary with the crash file directly. To minimize
a reproducible crash and replay the resulting regression after fixing it:

```sh
build-fuzz/fuzz_operations -minimize_crash=1 -max_total_time=60 \
  -exact_artifact_path=minimized-crash crashes/crash-INPUT_HASH
build-fuzz/fuzz_operations minimized-crash
```

After fixing the underlying issue, retain the minimized input under
`tests/fuzz-regressions/operations/` or `tests/fuzz-regressions/encodings/`
as appropriate for replay by both the smoke and sustained suites. Keep
a separate corpus for each target and build configuration. Retain the
original synthetic input, configuration and command in the private
security report if a crash could be a vulnerability.

## Optimized binaries

The [optimized release workflow](../.github/workflows/release-evidence.yml)
tests Linux x86-64 GCC and Clang Release builds with portable C, wide C
and native assembly, with and without LTO. It runs differential and
context/keypair clearing tests in both unannotated production static and
shared configurations. A separate optimized static build with Memcheck
annotations checks secret-dependent control flow and addresses.
It records features visible to Memcheck,
because Valgrind can mask features even when it emulates the instructions
(for example ADX on Valgrind 3.22). The normal annotated test follows the
visible CPU dispatch and also exercises the assembly inversion in native
builds.

Two additional native Memcheck cases run when the launcher verifies
BMI2 and ADX with CPUID outside Valgrind. The raw guard-page case marks
every word of the assembly input buffers secret, exercises the inversion,
doubling and mixed-addition kernels with separate and in-place operands,
and releases only the outputs to the known-answer or OpenSSL checks.
This does not depend on the CPUID mask used inside Valgrind. The static
test-only native group translation unit overrides the masked CPUID
bits for the normal annotated arithmetic, context, keygen, ECDH and
signing suite. It links the same library archive and changes only
dispatch inside the separate test executable; the production source,
dispatch, library and installed interface are unchanged. A failure to
emulate the instructions fails the native tests. Absent host support
explicitly skips them; the native hosted workflow requires host support.

Ordinary Memcheck against the production build checks memory access errors
without annotations. The annotated tests cover selected synthetic cases;
they do not constitute a proof of constant-time execution or complete
memory safety for all inputs.
QEMU feature masks exercise the production native and C point dispatch
paths with the same binaries. QEMU results establish functional checks;
they are not a native timing screen.

For each production build inspect disassembly of the actual library and
linked consumers (especially when LTO can inline or eliminate functions).
Check context destroy/reset, keypair clear, temporary signing scalars and
nonce state, ECDH shared coordinates, and secret point/scalar intermediates.
Follow optimized stores and their destinations, including inlined
`secure_clear` sites. A passing public-buffer clear test alone does not
establish erasure of internal temporaries. Record the exact binary hash,
reviewed routines and findings in the release evidence. The workflow saves
compiler settings, test logs, binary hashes and disassembly for inspection.
For production static builds it records the archive hash and linked consumer
disassembly, including the keypair, context, signing retry and API tests.
It also saves disassembly of archives built without LTO.
LTO archives can contain compiler intermediate representation, so inspect
the final linked consumers to review machine-code erasure.

Extend this procedure to the target platform, compiler, artifact type
(static/shared) and optimization level being distributed. The hosted
matrix supplements the existing cross-platform CI. A hosted workflow
alone does not establish evidence for a release binary built elsewhere.

## Controlled timing screens

Use a quiet, controlled machine, an isolated or otherwise unloaded CPU
core with stable frequency, and the exact release compiler/flags. Record
CPU model, microcode, OS, power/frequency settings and core affinity.
Build the timing collector with the same configuration; the collector
must link the production library. The following example enables the native
wide backend. Repeat for each supported release configuration and for
both actual CPU dispatch paths on appropriate physical hardware.

```sh
cmake -S . -B build-timing -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DSECP521R1_TIMING_TESTS=ON -DSECP521R1_FIELD_BACKEND=wide -DSECP521R1_X86_64_ASM=ON
cmake --build build-timing --parallel
python3 tools/release-timing.py build-timing/timing_samples timing-evidence \
  --build build-timing --cpu 2 --expect-backend wide-asm-native \
  --samples 20000 --seed 521 --seed 602 --seed 713
```

Use an available core in place of core 2. The runner checks the expected
backend on that core before collecting evidence. Each trace records the
collector's field configuration and, for assembly builds, the point path
predicted by CPUID. Use `wide-asm-native` with BMI2 and ADX and
`wide-asm-fallback` on hardware lacking either feature. Both use assembly
field inversion. Use `wide` and `portable` for the two C-only builds.
The runner calibrates before
each trace using the existing positive control and stores raw operation
traces, analysis and configuration. The local evidence includes UTC
start/end timestamps, load averages, kernel, selected CPU microcode and
SMT siblings, inherited affinity and available frequency and energy
policy settings. Review the host conditions alongside the timing traces.
If recording the end snapshot fails, the runner reports incomplete
evidence without changing the screening exit status. It returns nonzero if any screen
reaches the Welch threshold of five or has a setup/calibration error.
Investigate signals, repeat with additional seeds and controlled conditions,
and document the disposition before tagging. Do not substitute the small
hosted collector smoke test or an emulated CPU timing run for this screen.

Before release, obtain independent review of the signing and nonce paths,
context derivation, secret arithmetic and point multiplication (including
assembly wrappers), ECDH, key generation, tweaks, callback boundaries,
and clearing. Publish the review scope, configurations, findings and
disposition appropriate for adopters. Controlled-hardware multi-seed
release runs, full optimized erasure review, and independent review
remain required evidence; this procedure does not assert that they
have been completed.
