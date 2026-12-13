# Wycheproof P-521 ECDH vectors

The fixtures come from the C2SP Wycheproof project at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. They retain all 661 source cases
and the original outcome labels. The importer pads private keys to 66 bytes
and writes a space-separated fixture for the C test runner. An empty value is
represented by a hyphen. The test data is distributed under the upstream
[Apache License 2.0](LICENSE). [Pinned source vectors][vectors]

To regenerate from a local copy of the pinned source file, run

```sh
python3 tools/import-wycheproof-ecdh.py ecdh_secp521r1_ecpoint_test.json > tests/vectors/wycheproof-p521-ecdh.txt
```

[vectors]: https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdh_secp521r1_ecpoint_test.json
