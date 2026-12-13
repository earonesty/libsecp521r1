# Wycheproof P-521 vectors

The fixtures come from the C2SP Wycheproof project at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. They retain all 661 ECDH, 542 DER
ECDSA, and 318 compact ECDSA cases with their original outcomes. The importer
pads ECDH private keys to 66 bytes and writes space-separated fixtures. An
empty value is represented by a hyphen. The test data is distributed under
the upstream [Apache License 2.0](LICENSE). [ECDH vectors][ecdh] ·
[DER ECDSA vectors][der] · [Compact ECDSA vectors][compact]

To regenerate from a local copy of the pinned source file, run

```sh
python3 tools/import-wycheproof.py ecdh ecdh_secp521r1_ecpoint_test.json > tests/vectors/wycheproof-p521-ecdh.txt
python3 tools/import-wycheproof.py der ecdsa_secp521r1_sha512_test.json > tests/vectors/wycheproof-p521-ecdsa-der.txt
python3 tools/import-wycheproof.py compact ecdsa_secp521r1_sha512_p1363_test.json > tests/vectors/wycheproof-p521-ecdsa-compact.txt
```

[ecdh]: https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdh_secp521r1_ecpoint_test.json
[der]: https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp521r1_sha512_test.json
[compact]: https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp521r1_sha512_p1363_test.json
