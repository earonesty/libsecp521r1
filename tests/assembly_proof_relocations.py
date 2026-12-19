#!/usr/bin/env python3
"""Exercise the proof-input check on altered copies of a shared library."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_x64


def main():
    library = Path(sys.argv[1])
    checker = Path(__file__).resolve().parents[1] / "tools" / "check-assembly-proof.py"
    original = library.read_bytes()
    relative = ENUM_RELOC_TYPE_x64["R_X86_64_RELATIVE"]
    with library.open("rb") as stream:
        elf = ELFFile(stream)
        symbol = elf.get_section_by_name(".symtab").get_symbol_by_name("secp521r1_x86_inverse")[0]
        section = elf.get_section(symbol["st_shndx"])
        address = section["sh_addr"]
        end = address + section["sh_size"]
        relocations = elf.get_section_by_name(".rela.dyn")
        index = next(i for i, relocation in enumerate(relocations.iter_relocations())
                     if relocation["r_info_type"] == relative)
        entry_offset = relocations["sh_offset"] + index * relocations["sh_entsize"]

    # Only mutate relocation metadata in temporary copies. Do not load them.
    cases = (
        ("R_X86_64_RELATIVE", address - 8, None),
        ("R_X86_64_RELATIVE", address - 4, "relocation overlaps executable section"),
        ("R_X86_64_RELATIVE", end - 1, "relocation overlaps executable section"),
        ("R_X86_64_32", address - 4, None),
        ("R_X86_64_TLSDESC", address - 12, "relocation overlaps executable section"),
        ("R_X86_64_COPY", end + 8, "unsupported dynamic relocation type"),
    )
    with tempfile.TemporaryDirectory() as temp:
        mutated = Path(temp) / "libsecp521r1.so"
        for kind, target, error in cases:
            data = bytearray(original)
            struct.pack_into("<QQ", data, entry_offset, target, ENUM_RELOC_TYPE_x64[kind])
            mutated.write_bytes(data)
            result = subprocess.run([sys.executable, str(checker), str(mutated)],
                                    capture_output=True, text=True)
            if error is None:
                if result.returncode != 0:
                    raise RuntimeError(result.stderr)
            elif result.returncode != 1 or error not in result.stderr:
                raise RuntimeError(f"{kind} at {target:#x}: expected {error!r}, got {result.stderr!r}")
    print("Dynamic relocation boundary checks passed")


if __name__ == "__main__":
    main()
