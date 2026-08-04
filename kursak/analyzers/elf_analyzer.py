"""Pure-Python Linux ELF static analyzer.

This module does not execute the sample. It parses ELF headers and scans the
binary byte stream for strings/symbol-like indicators. pyelftools is not a hard
runtime requirement, so the CLI still works in minimal environments.
"""

from __future__ import annotations

import math
import struct
from pathlib import Path

from kursak.core.exceptions import UnsupportedFormatError
from kursak.core.strings import extract_strings
from kursak.linux.suspicious_symbols import categorize_symbol
from kursak.models.schemas import ELFAnalysisResult, ELFProgramHeader, ELFSection

EI_CLASS = {1: "32-bit", 2: "64-bit"}
EI_DATA = {1: "little", 2: "big"}
E_TYPE = {0: "none", 1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}
E_MACHINE = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}
P_TYPE = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 7: "TLS"}
S_TYPE = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
}
BENIGN_HIGH_ENTROPY_SECTIONS = {
    ".gnu_debugdata",
    ".gnu_debuglink",
    ".eh_frame",
    ".eh_frame_hdr",
    ".note.gnu.build-id",
}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    total = len(data)
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 3)


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def _section_flags(flags: int) -> str:
    out = []
    if flags & 0x1:
        out.append("WRITE")
    if flags & 0x2:
        out.append("ALLOC")
    if flags & 0x4:
        out.append("EXEC")
    return "|".join(out) or "0"


def analyze_elf(file_path: Path | str, *, high_entropy_threshold: float = 7.2) -> ELFAnalysisResult:
    path = Path(file_path)
    data = path.read_bytes()
    if len(data) < 16 or not data.startswith(b"\x7fELF"):
        raise UnsupportedFormatError("Target is not an ELF file.")

    elf_class_byte = data[4]
    data_byte = data[5]
    elf_class = EI_CLASS.get(elf_class_byte, "unknown")
    endianness = EI_DATA.get(data_byte, "unknown")
    if elf_class == "unknown" or endianness == "unknown":
        return ELFAnalysisResult(
            is_elf=True,
            elf_class=elf_class,
            endianness=endianness,
            warnings=["Unsupported ELF class or endianness."],
        )

    endian = "<" if endianness == "little" else ">"
    warnings: list[str] = []

    try:
        if elf_class_byte == 2:
            hdr = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
            (
                e_type,
                e_machine,
                _version,
                e_entry,
                e_phoff,
                e_shoff,
                _flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = hdr
            ph_fmt = endian + "IIQQQQQQ"
            sh_fmt = endian + "IIQQQQIIQQ"
        else:
            hdr = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
            (
                e_type,
                e_machine,
                _version,
                e_entry,
                e_phoff,
                e_shoff,
                _flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = hdr
            ph_fmt = endian + "IIIIIIII"
            sh_fmt = endian + "IIIIIIIIII"
    except struct.error as exc:
        return ELFAnalysisResult(
            is_elf=True,
            elf_class=elf_class,
            endianness=endianness,
            warnings=[f"ELF header parse failed: {exc}"],
        )

    program_headers: list[ELFProgramHeader] = []
    has_dynamic = False
    has_interp = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        try:
            vals = struct.unpack_from(ph_fmt, data, off)
        except struct.error:
            warnings.append(f"Program header {i} is truncated.")
            continue
        if elf_class_byte == 2:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = vals
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = vals
        seg_type = P_TYPE.get(p_type, str(p_type))
        has_dynamic = has_dynamic or p_type == 2
        has_interp = has_interp or p_type == 3
        program_headers.append(
            ELFProgramHeader(
                segment_type=seg_type,
                offset=p_offset,
                virtual_address=p_vaddr,
                file_size=p_filesz,
                memory_size=p_memsz,
                flags=str(p_flags),
            )
        )

    # Raw section records for name lookup.
    section_records = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        try:
            vals = struct.unpack_from(sh_fmt, data, off)
        except struct.error:
            warnings.append(f"Section header {i} is truncated.")
            continue
        if elf_class_byte == 2:
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                _link,
                _info,
                _addralign,
                _entsize,
            ) = vals
        else:
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                _link,
                _info,
                _addralign,
                _entsize,
            ) = vals
        section_records.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

    shstr = b""
    if 0 <= e_shstrndx < len(section_records):
        _, _, _, _, shstr_off, shstr_size = section_records[e_shstrndx]
        shstr = data[shstr_off : shstr_off + shstr_size]

    sections: list[ELFSection] = []
    high_entropy: list[str] = []
    names: list[str] = []
    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in section_records:
        name = _read_cstr(shstr, sh_name) if shstr else ""
        names.append(name)
        raw = b"" if sh_type == 8 else data[sh_offset : sh_offset + sh_size]
        ent = _entropy(raw)
        is_exec = bool(sh_flags & 0x4)
        is_suspicious_named = bool(
            name
            and name not in BENIGN_HIGH_ENTROPY_SECTIONS
            and (name.upper().startswith("UPX") or not name.startswith("."))
        )
        if (
            sh_size > 256
            and ent >= high_entropy_threshold
            and name not in BENIGN_HIGH_ENTROPY_SECTIONS
            and (is_exec or is_suspicious_named)
        ):
            high_entropy.append(name or f"offset_{sh_offset:x}")
        sections.append(
            ELFSection(
                name=name or "<unnamed>",
                section_type=S_TYPE.get(sh_type, str(sh_type)),
                virtual_address=sh_addr,
                offset=sh_offset,
                size=sh_size,
                entropy=ent,
                flags=_section_flags(sh_flags),
            )
        )

    str_res = extract_strings(path)
    strings = str_res.strings
    dynamic_libraries = sorted({s for s in strings if s.startswith("lib") and ".so" in s})[:200]

    suspicious = []
    imported = []
    for s in strings:
        for token in s.replace(",", " ").replace(";", " ").split():
            sym = categorize_symbol(token)
            if sym:
                suspicious.append(sym)
                imported.append(sym.symbol)
    # Deduplicate preserving first seen
    seen: set[str] = set()
    dedup_suspicious = []
    for x in suspicious:
        if x.symbol not in seen:
            seen.add(x.symbol)
            dedup_suspicious.append(x)
    suspicious = dedup_suspicious
    imported_symbols = sorted(set(imported))

    names_set = set(names)
    is_stripped = ".symtab" not in names_set
    packers = []
    if any("UPX" in s for s in strings) or any(n.upper().startswith("UPX") for n in names):
        packers.append("UPX indicator")
    if high_entropy:
        packers.append("high entropy executable or suspicious section(s)")

    return ELFAnalysisResult(
        is_elf=True,
        elf_class=elf_class,
        endianness=endianness,
        architecture=E_MACHINE.get(e_machine, f"unknown({e_machine})"),
        elf_type=E_TYPE.get(e_type, str(e_type)),
        entry_point=e_entry,
        is_pie=(e_type == 3 and has_interp),
        is_static=not has_dynamic,
        is_stripped=is_stripped,
        dynamic_libraries=dynamic_libraries,
        imported_symbols=imported_symbols,
        exported_symbols=[],
        sections=sections,
        program_headers=program_headers,
        high_entropy_sections=high_entropy,
        packer_indicators=packers,
        suspicious_symbols=suspicious,
        warnings=warnings,
    )
