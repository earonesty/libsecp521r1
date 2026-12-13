#!/usr/bin/env python3
"""Extract the pinned Wycheproof P-521 ECDH fixtures used in tests."""
import argparse
import hashlib
import json
from pathlib import Path

SOURCE_SHA256 = "87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    options = parser.parse_args()
    source = options.source.read_bytes()
    if hashlib.sha256(source).hexdigest() != SOURCE_SHA256:
        parser.error("input does not match the pinned Wycheproof source")
    document = json.loads(source)
    tests = [test for group in document["testGroups"] for test in group["tests"]]
    if len(tests) != document["numberOfTests"]:
        parser.error("unexpected vector count")

    print("# tcId result public private shared")
    for test in tests:
        public = test["public"] or "-"
        private = int(test["private"], 16).to_bytes(66, "big").hex()
        shared = test["shared"] or "-"
        print(test["tcId"], test["result"], public, private, shared)


if __name__ == "__main__":
    main()
