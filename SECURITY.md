# Security policy

Report suspected security issues through [GitHub private vulnerability
reporting](https://github.com/earonesty/libsecp521r1/security/advisories/new).
Include the affected commit, compiler and flags, platform, observed behavior,
and a test case with synthetic data when available. Use synthetic keys in
timing traces and attachments.

The [engineering and verification notes](docs/parity.md) document
secret-data checks, platform-specific timing, and the configurations tested.

## Secret inputs and outputs

Key creation, signing, ECDH, keypair operations, and secret-key tweaks
treat private scalars as secret. Signing also treats nonce candidates as
secret. Its exceptional retry decision is released as documented in the
[signing notes](docs/parity.md#ecdsa). Public verification and recovery,
public-key parsing, and public tweaks use public inputs and may vary
execution time with those inputs.

Caller-supplied nonce functions receive secret key material and must
keep it private. They must generate unpredictable nonces and protect
secret-dependent control flow and memory access. The callback status
and signing retry count are public.

To enable blinding, seed a context with fresh cryptographic randomness from
the application and use the context-aware entry points. Context
randomization and destruction require exclusive access. The application
owns its input key buffers, extracted secrets, and any copies of keypairs.
Call `secp521r1_keypair_clear` on each keypair copy after use. Pass raw ECDH
output through the authenticated protocol's key derivation. Derivation
callbacks must treat both coordinates as secret. Keep callback work
constant-time and use its output only after ECDH reports success.

## Scope of current tests

The optimized Memcheck tests exercise secret-dependent control flow and
memory access. The [timing check](docs/parity.md#statistical-timing) measures
selected operations on a specific machine and build. Power and
electromagnetic measurements remain pending.

## Release threat model and evidence

The software threat model treats observations of execution time and
secret-dependent branches or memory addresses (including table and cache
access patterns) as relevant to an attacker who can provide public inputs
or observe the host. Secret inputs include private scalars, secret tweaks,
nonce candidates, context seeds and derived blinding values, and the ECDH
shared point. Treat caller inputs and outputs as confidential whenever the
protocol requires it. The API intentionally releases operation return
codes, public keys and signatures, recovery identifiers, configured lengths,
encoding choices, context mode, and CPU dispatch decisions. Signing releases
its exceptional retry decision and callback status. Callback invocation
does not release the candidate nonce, private key, or shared coordinates;
the application must keep their processing confidential.

The library explicitly clears context storage and keypairs on destroy and
clear, as well as selected secret-bearing objects at their lifetime
boundaries, including signing keys and nonce state, ECDH output temporaries,
scalar and field encoding buffers, and scalar Montgomery product buffers.
Optimized code inspection must establish that these clearing stores survive
compilation. Other arithmetic scratch storage, including the native assembly
stack workspace, registers, compiler-generated spills, caller copies and OS
snapshots, is outside the erasure guarantee. Cache effects
and timing are investigated by dataflow checks and statistical screening;
these tests do not establish resistance against all microarchitectural
observations. Physical power, electromagnetic, and fault-injection
resistance have not been demonstrated.

Before tagging a release, follow the evidence procedure in
[release validation](docs/release-validation.md), including investigation
of timing signals, inspection of optimized clearing, and independent
review of the secret-processing paths. Record the scope and disposition
of the review.
