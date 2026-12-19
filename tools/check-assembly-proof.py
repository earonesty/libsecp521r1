#!/usr/bin/env python3
"""Check native ELF function bytes against pinned s2n-bignum HOL Light inputs."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_D_TAG, ENUM_RELOC_TYPE_x64


UPSTREAM = "aa59eba476b9f08fd1f09b6db5ede656f2f48eb0"
# The full (with ENDBR64) *_mc literal, its size, and the proof file's SHA-256.
# Regenerate/verify these from the pinned upstream sources using --proof-dir.
ROUTINES = {
    "secp521r1_x86_inverse": (
        "bignum_inv_p521", 7146,
        "5ab5e470ad99648bd6a0f3a0b064afb25179dcbb65652798eb19dc8bbc84f76a",
        "e129d7c90296b2f3d4dc8a63ab18e3c16540ca134bf0a80fc0bd9a3b8dde2eba",
    ),
    "secp521r1_x86_jdouble": (
        "p521_jdouble", 15857,
        "4354b77a55761b09ef244e8963db3a516be2e85dc6420196d62fd4c855ca28b5",
        "0e6e38c7844d1b0c17bb7143b497b97a916b0075c765a8f621a172909886a643",
    ),
    "secp521r1_x86_jmixadd": (
        "p521_jmixadd", 22853,
        "46caef22421f84d2a3775ebd2a6a0ff15ea7a2ed55773220e812d44de44ff2f8",
        "6bfae9b87e063c6609406b4d67b079fdda8811fec5057b7bf224a7e116dcee7d",
    ),
}


# Fixed write widths for supported dynamic relocations in the AMD64 LP64 ABI.
# COPY has a symbol-dependent write length and is deliberately unsupported.
DYNAMIC_RELOCATION_WIDTHS = {
    ENUM_RELOC_TYPE_x64[name]: width
    for name, width in (
        ("R_X86_64_NONE", 0),
        ("R_X86_64_64", 8),
        ("R_X86_64_PC32", 4),
        ("R_X86_64_GLOB_DAT", 8),
        ("R_X86_64_JUMP_SLOT", 8),
        ("R_X86_64_RELATIVE", 8),
        ("R_X86_64_32", 4),
        ("R_X86_64_32S", 4),
        ("R_X86_64_DTPMOD64", 8),
        ("R_X86_64_DTPOFF64", 8),
        ("R_X86_64_TPOFF64", 8),
        ("R_X86_64_TLSDESC", 16),
        ("R_X86_64_IRELATIVE", 8),
    )
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_proofs(directory):
    """Validate the pins against each original, unmodified HOL proof source."""
    for routine, size, digest, source_digest in ROUTINES.values():
        source = (directory / f"{routine}.ml").read_bytes()
        require(hashlib.sha256(source).hexdigest() == source_digest,
                f"{routine}: proof source differs from pinned revision {UPSTREAM}")
        match = re.search(
            rb'let\s+' + routine.encode() + rb'_mc\s*=\s*define_assert_from_elf\s+'
            rb'"[^"]+"\s+"[^"]+"\s*\[([^]]+)\]', source)
        require(match is not None, f"{routine}: missing asserted machine-code literal")
        literal = re.sub(rb'\(\*.*?\*\)', b'', match[1], flags=re.S)
        tokens = [token.strip() for token in literal.strip().rstrip(b';').split(b';')]
        require(all(re.fullmatch(rb'0x[0-9a-fA-F]{2}', token) for token in tokens),
                f"{routine}: unrecognized byte literal")
        code = bytes(int(token, 16) for token in tokens)
        theorem = routine.upper().encode() + b'_SUBROUTINE_CORRECT'
        require(re.search(rb'let\s+' + theorem + rb'\s*=', source) is not None,
                f"{routine}: missing System V ABI theorem")
        require(len(code) == size and hashlib.sha256(code).hexdigest() == digest,
                f"{routine}: machine-code literal differs from checked-in pin")
        print(f"{routine}: upstream proof pin verified")


def elf_members(path):
    """Yield each object of a regular ar archive, or the linked ELF itself."""
    with path.open("rb") as stream:
        magic = stream.read(8)
    if magic == b'!<arch>\n':
        names = subprocess.check_output(["ar", "t", str(path)], text=True).splitlines()
        require(len(names) == len(set(names)), f"{path}: duplicate archive member names")
        for name in names:
            data = subprocess.check_output(["ar", "p", str(path), name])
            yield f"{path}({name})", ELFFile(io.BytesIO(data)), "ET_REL"
    else:
        require(magic.startswith(b'\x7fELF'), f"{path}: expected ELF or regular ar archive")
        yield str(path), ELFFile(io.BytesIO(path.read_bytes())), "ET_DYN"


def mapped_offset(elf, address, size, label, executable=False):
    """Resolve an entire range through one unambiguous file-backed PT_LOAD."""
    covering = [segment for segment in elf.iter_segments(type="PT_LOAD")
                if segment["p_vaddr"] < address + size and
                address < segment["p_vaddr"] + segment["p_memsz"]]
    require(len(covering) == 1, f"{label}: expected one covering load segment")
    segment = covering[0]
    require(size > 0 and segment["p_vaddr"] <= address and
            address + size <= segment["p_vaddr"] + min(segment["p_filesz"], segment["p_memsz"]) and
            (not executable or segment["p_flags"] & 1),
            f"{label}: range is not fully file-backed by the required load segment")
    offset = segment["p_offset"] + address - segment["p_vaddr"]
    require(offset + size <= elf.stream.seek(0, 2), f"{label}: mapped range exceeds file size")
    return offset


def check_elf(label, elf, expected_type, found):
    require(elf.elfclass == 64 and elf.little_endian and
            elf.header.e_machine == "EM_X86_64" and elf.header.e_type == expected_type,
            f"{label}: expected little-endian x86-64 {expected_type}")
    dynamic_relocations = []
    if expected_type == "ET_DYN":
        # The loader reads relocation tables through PT_DYNAMIC, even when
        # their corresponding section headers are absent or inconsistent.
        segments = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_DYNAMIC"]
        require(len(segments) == 1, f"{label}: expected one dynamic segment")
        dynamic = segments[0]
        size = dynamic["p_filesz"]
        require(mapped_offset(elf, dynamic["p_vaddr"], size, f"{label}: dynamic segment") == dynamic["p_offset"],
                f"{label}: dynamic segment is not uniquely mapped at its file offset")
        require(size % 16 == 0 and size <= dynamic["p_memsz"], f"{label}: invalid dynamic segment size")
        elf.stream.seek(dynamic["p_offset"])
        require(any(tag == 0 for tag, _ in struct.iter_unpack("<QQ", elf.stream.read(size))),
                f"{label}: dynamic segment has no in-bounds terminator")
        entries = list(dynamic.iter_tags())
        tags = [tag.entry.d_tag for tag in entries]
        require(not any(tag in tags for tag in ("DT_RELR", "DT_ANDROID_REL", "DT_ANDROID_RELA", "DT_ANDROID_RELR")),
                f"{label}: packed relative relocations are unsupported")
        # pyelftools and the loader can select different duplicate entries.
        for tag in ("DT_REL", "DT_RELSZ", "DT_RELENT", "DT_RELCOUNT",
                    "DT_RELA", "DT_RELASZ", "DT_RELAENT", "DT_RELACOUNT",
                    "DT_JMPREL", "DT_PLTRELSZ", "DT_PLTREL"):
            require(tags.count(tag) <= 1, f"{label}: duplicate {tag} dynamic tag")
        values = {tag.entry.d_tag: tag.entry.d_val for tag in entries}
        for address_tag, size_tag, entry_size in (("DT_REL", "DT_RELSZ", 16),
                                                  ("DT_RELA", "DT_RELASZ", 24),
                                                  ("DT_JMPREL", "DT_PLTRELSZ", None)):
            if address_tag not in values:
                continue
            require(size_tag in values, f"{label}: missing {size_tag} tag")
            table_size = values[size_tag]
            if entry_size is None:
                require(values.get("DT_PLTREL") in (ENUM_D_TAG["DT_RELA"], ENUM_D_TAG["DT_REL"]),
                        f"{label}: invalid DT_PLTREL tag")
                entry_size = 24 if values["DT_PLTREL"] == ENUM_D_TAG["DT_RELA"] else 16
            require(table_size % entry_size == 0, f"{label}: invalid {size_tag} size")
            if table_size:
                mapped_offset(elf, values[address_tag], table_size, f"{label}: {address_tag} table")
        for table in dynamic.get_relocation_tables().values():
            dynamic_relocations.extend(table.iter_relocations())

    symbols = elf.get_section_by_name(".symtab")
    require(symbols is not None, f"{label}: symbol table missing")
    for symbol in symbols.iter_symbols():
        if symbol.name not in ROUTINES or symbol["st_shndx"] == "SHN_UNDEF":
            continue
        name = symbol.name
        require(name not in found, f"{label}: duplicate definition of {name}")
        _, size, digest, _ = ROUTINES[name]
        index = symbol["st_shndx"]
        require(isinstance(index, int) and symbol["st_info"]["type"] == "STT_FUNC",
                f"{label}: {name} is not a defined function")
        section = elf.get_section(index)
        require(section["sh_flags"] & 0x4, f"{label}: {name} is not executable")
        start = symbol["st_value"] - section["sh_addr"]
        require(symbol["st_size"] == size and 0 <= start <= section["sh_size"] - size,
                f"{label}: unexpected size or bounds for {name}")
        code = section.data()[start:start + size]
        require(hashlib.sha256(code).hexdigest() == digest, f"{label}: {name} byte mismatch")
        if expected_type == "ET_DYN":
            address = symbol["st_value"]
            offset = section["sh_offset"] + start
            require(mapped_offset(elf, address, size, f"{label}: {name}", executable=True) == offset,
                    f"{label}: {name} is not mapped at its executable section file offset")

        # No instruction relocations are supported. For relocatable objects,
        # sh_info identifies the section to modify; in a linked shared object
        # dynamic relocations use virtual addresses. Reject any text relocation
        # (including one starting immediately before the section).
        if expected_type == "ET_REL":
            for relocation_section in elf.iter_sections():
                if relocation_section["sh_type"] in ("SHT_REL", "SHT_RELA", "SHT_RELR"):
                    require(relocation_section["sh_info"] != index or
                            relocation_section["sh_size"] == 0,
                            f"{label}: relocation targets executable section for {name}")
        else:
            address = section["sh_addr"]
            end = address + section["sh_size"]
            for relocation in dynamic_relocations:
                kind = relocation["r_info_type"]
                width = DYNAMIC_RELOCATION_WIDTHS.get(kind)
                require(width is not None, f"{label}: unsupported dynamic relocation type {kind}")
                offset = relocation["r_offset"]
                require(width == 0 or offset + width <= address or offset >= end,
                        f"{label}: relocation overlaps executable section for {name}")
        found.add(name)
        print(f"{label}: {name} ({size} bytes) matches HOL Light input")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, help="unstripped Linux x86-64 .a or .so")
    parser.add_argument("--proof-dir", type=Path,
                        help="verify the original three pinned upstream .ml files too")
    args = parser.parse_args()
    try:
        if args.proof_dir:
            check_proofs(args.proof_dir)
        found = set()
        for label, elf, kind in elf_members(args.library):
            check_elf(label, elf, kind, found)
        require(found == set(ROUTINES), f"missing functions: {set(ROUTINES) - found}")
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
