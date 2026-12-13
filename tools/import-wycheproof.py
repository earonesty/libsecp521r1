#!/usr/bin/env python3
"""Extract the pinned Wycheproof P-521 fixtures for the offline C tests."""
import argparse
import hashlib
import json
from pathlib import Path

SOURCE_SHA256 = {
    "ecdh": "87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35",
    "der": "0fa3bb09a2319242253028b53d555fb8ec2081d891271321205cdaeabb3eef3e",
    "compact": "d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840",
}
ENCODING_FAILURES = {
    "BerEncodedSignature", "IntegerOverflow", "InvalidEncoding",
    "InvalidTypesInSignature", "SignatureSize",
}


def write_ecdh(groups):
    print("# tcId result public private shared")
    for group in groups:
        for test in group["tests"]:
            public = test["public"] or "-"
            private = int(test["private"], 16).to_bytes(66, "big").hex()
            print(test["tcId"], test["result"], public, private, test["shared"] or "-")


def write_ecdsa(groups):
    print("# tcId result reject_encoding public message signature")
    for group in groups:
        public = group["publicKey"]["uncompressed"]
        for test in group["tests"]:
            reject_encoding = test["result"] == "invalid" and bool(
                ENCODING_FAILURES.intersection(test["flags"])
            )
            print(test["tcId"], test["result"], int(reject_encoding),
                  public, test["msg"] or "-", test["sig"] or "-")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=SOURCE_SHA256)
    parser.add_argument("source", type=Path)
    options = parser.parse_args()
    source = options.source.read_bytes()
    if hashlib.sha256(source).hexdigest() != SOURCE_SHA256[options.kind]:
        parser.error("input does not match the pinned Wycheproof source")
    document = json.loads(source)
    groups = document["testGroups"]
    if sum(len(group["tests"]) for group in groups) != document["numberOfTests"]:
        parser.error("unexpected vector count")
    if options.kind == "ecdh":
        write_ecdh(groups)
    else:
        write_ecdsa(groups)


if __name__ == "__main__":
    main()
