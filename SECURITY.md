# Security policy

Report suspected security issues through [GitHub private vulnerability
reporting](https://github.com/earonesty/libsecp521r1/security/advisories/new).
Include the affected commit, compiler and flags, platform, observed behavior,
and a test case with synthetic data when available. Use synthetic keys in
timing traces and attachments.

The library is under development. The [parity checklist](docs/parity.md)
tracks the evidence required for release, including validation of secret-data
handling and platform-specific timing.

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
