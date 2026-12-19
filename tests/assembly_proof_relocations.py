#!/usr/bin/env python3
"""Exercise the proof-input check on altered copies of a shared library."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_D_TAG, ENUM_RELOC_TYPE_x64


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
        # ELF64_Shdr.sh_type follows its 32-bit sh_name field.
        section_type_offset = (elf["e_shoff"] + elf.get_section_index(".rela.dyn") *
                               elf["e_shentsize"] + 4)
        dynamic_index, dynamic = next((i, segment) for i, segment in enumerate(elf.iter_segments())
                                      if segment["p_type"] == "PT_DYNAMIC")
        # ELF64_Phdr.p_offset follows p_type and p_flags (two 32-bit words).
        dynamic_file_offset = elf["e_phoff"] + dynamic_index * elf["e_phentsize"] + 8
        dynamic_offset = dynamic["p_offset"]
        tags = list(dynamic.iter_tags())
        # Replace an unrelated tag before DT_RELASZ with a shorter duplicate.
        relasz_index = next(i for i, tag in enumerate(tags) if tag.entry.d_tag == "DT_RELASZ")
        duplicate_index = next(i for i, tag in enumerate(tags[:relasz_index])
                               if tag.entry.d_tag == "DT_INIT_ARRAYSZ")
        duplicate_offset = dynamic["p_offset"] + duplicate_index * 16
        relasz_value_offset = dynamic["p_offset"] + relasz_index * 16 + 8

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

        # Hide the relocation table from section readers by changing its
        # section type to SHT_PROGBITS. PT_DYNAMIC still points to the entry.
        data = bytearray(original)
        struct.pack_into("<Q", data, entry_offset, address - 4)
        struct.pack_into("<I", data, section_type_offset, 1)
        mutated.write_bytes(data)
        result = subprocess.run([sys.executable, str(checker), str(mutated)],
                                capture_output=True, text=True)
        if result.returncode != 1 or "relocation overlaps executable section" not in result.stderr:
            raise RuntimeError(f"loader-visible relocation was not rejected: {result.stderr!r}")
        data = bytearray(original)
        struct.pack_into("<QQ", data, duplicate_offset, ENUM_D_TAG["DT_RELASZ"], 0)
        struct.pack_into("<Q", data, entry_offset, address - 4)
        mutated.write_bytes(data)
        result = subprocess.run([sys.executable, str(checker), str(mutated)],
                                capture_output=True, text=True)
        if result.returncode != 1 or "duplicate DT_RELASZ dynamic tag" not in result.stderr:
            raise RuntimeError(f"duplicate relocation tag was not rejected: {result.stderr!r}")
        data = bytearray(original)
        struct.pack_into("<Q", data, dynamic_file_offset, dynamic_offset + 16)
        mutated.write_bytes(data)
        result = subprocess.run([sys.executable, str(checker), str(mutated)],
                                capture_output=True, text=True)
        if result.returncode != 1 or "dynamic segment is not uniquely mapped" not in result.stderr:
            raise RuntimeError(f"mismatched dynamic segment was not rejected: {result.stderr!r}")
        data = bytearray(original)
        struct.pack_into("<Q", data, relasz_value_offset, 24 * 1000000)
        mutated.write_bytes(data)
        result = subprocess.run([sys.executable, str(checker), str(mutated)],
                                capture_output=True, text=True)
        if result.returncode != 1 or "DT_RELA table" not in result.stderr:
            raise RuntimeError(f"out-of-range relocation table was not rejected: {result.stderr!r}")
    print("Dynamic relocation boundary, loader-view, duplicate-tag, and mapping checks passed")


if __name__ == "__main__":
    main()
