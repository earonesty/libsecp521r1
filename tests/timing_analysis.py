"""Verify deterministic timing analysis without timing-dependent CI criteria."""

from pathlib import Path
import runpy


timing = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools" / "check-timing.py"))
metadata = """operation,ecdh
context,blinded
backend,wide
compiler,Clang 18
config,Release
seed,521
clock,CLOCK_MONOTONIC
ticks_per_second,1000000000
class,ticks
"""

assert timing["welch"]([1, 2, 3], [1, 2, 3]) == 0
assert timing["welch"]([1, 2, 3], [11, 12, 13]) < -timing["THRESHOLD"]
assert timing["welch"]([3, 3], [3, 3]) is None
assert timing["welch"]([1, 1], [2, 2]) == float("-inf")

balanced = metadata + "0,111\n1,211\n0,222\n1,322\n"
parsed, rate, groups = timing["read_trace"](balanced)
assert parsed["context"] == "blinded" and rate == 1000000000
assert groups == ([111, 222], [211, 322])

for bad in (metadata, balanced + "3,12\n", balanced + "1,-1\n"):
    try:
        timing["read_trace"](bad)
    except ValueError:
        continue
    raise AssertionError("Accepted invalid timing trace")
