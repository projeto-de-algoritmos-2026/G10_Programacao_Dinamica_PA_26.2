"""Validação e seleção de seções ELF64 little-endian x86-64."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass
from struct import Struct
from typing import Any

_HEADER = Struct("<16sHHIQQQIHHHHHH")
_SECTION = Struct("<IIQQQQIIQQ")
_MAX_SECTIONS = 4096
_MAX_NAME_BYTES = 1024
_SHN_XINDEX = 0xFFFF
_SHF_EXECINSTR = 0x4
_SHT_STRTAB = 3
_SHT_NOBITS = 8


def valid_elf_section_name(name: str) -> bool:
    """Valida um nome representável no seletor da API e no worker."""
    try:
        return 0 < len(name.encode("utf-8")) <= _MAX_NAME_BYTES and "\x00" not in name
    except UnicodeEncodeError:
        return False


class ELFFormatError(Exception):
    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


@dataclass(frozen=True, slots=True)
class _Section:
    index: int
    name: str
    kind: int
    flags: int
    address: int
    offset: int
    size: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & _SHF_EXECINSTR)


@dataclass(frozen=True, slots=True)
class ELFSectionRegion:
    file_sha256: str
    file_size: int
    region_sha256: str
    section_name: str
    section_index: int
    file_offset: int
    virtual_address: int
    byte_count: int
    flags: int
    data: bytes


def _parse_sections(binary: bytes, max_file_bytes: int) -> list[_Section]:
    if len(binary) > max_file_bytes:
        raise ELFFormatError(
            "file_size_limit_exceeded", "Arquivo ELF excede a cota de bytes.",
            requested=len(binary), limit=max_file_bytes,
        )
    if len(binary) < _HEADER.size or binary[:4] != b"\x7fELF":
        raise ELFFormatError("invalid_elf_format", "Cabeçalho ELF ausente ou truncado.")

    ident, kind, machine, version, _, _, table, _, header_size, _, _, entry_size, count, names = (
        _HEADER.unpack_from(binary)
    )
    if ident[4:6] != b"\x02\x01" or machine != 62:
        raise ELFFormatError("unsupported_architecture", "Esperado ELF64 x86-64 little-endian.")
    if ident[6] != 1 or version != 1 or header_size != _HEADER.size or kind not in (1, 2, 3):
        raise ELFFormatError("invalid_elf_format", "Versão, tamanho ou tipo do cabeçalho ELF inválido.")
    if entry_size != _SECTION.size or table < header_size or table + entry_size > len(binary):
        raise ELFFormatError("invalid_elf_format", "Tabela de seções ELF ausente ou inválida.")

    null_section = _SECTION.unpack_from(binary, table)
    count = count or null_section[5]
    names = null_section[6] if names == _SHN_XINDEX else names
    if not 0 < count <= _MAX_SECTIONS or table + count * entry_size > len(binary):
        raise ELFFormatError("invalid_elf_format", "Tamanho da tabela de seções ELF inválido.")
    if not 0 < names < count:
        raise ELFFormatError("invalid_elf_format", "Índice da tabela de nomes ELF inválido.")

    _, names_kind, _, _, names_start, names_size, *_ = _SECTION.unpack_from(
        binary, table + names * entry_size,
    )
    names_end = names_start + names_size
    if names_kind != _SHT_STRTAB or not names_size or names_end > len(binary):
        raise ELFFormatError("invalid_elf_format", "Tabela de nomes ELF inválida.")
    if binary[names_start] != 0 or binary[names_end - 1] != 0:
        raise ELFFormatError("invalid_elf_format", "Tabela de nomes ELF sem delimitadores nulos.")

    sections = []
    for index in range(1, count):
        name, kind, flags, address, offset, size, *_ = _SECTION.unpack_from(
            binary, table + index * entry_size,
        )
        if kind == 0:
            continue
        if (kind != _SHT_NOBITS and offset + size > len(binary)) or address + size > 1 << 64:
            raise ELFFormatError(
                "invalid_section_bounds", "Seção ELF fora dos limites.", section_index=index,
            )
        start = names_start + name
        end = binary.find(b"\x00", start, min(names_end, start + _MAX_NAME_BYTES + 1))
        if end == -1:
            raise ELFFormatError("invalid_elf_format", "Nome da seção ELF fora dos limites.", section_index=index)
        try:
            decoded = binary[start:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ELFFormatError("invalid_elf_format", "Nome da seção ELF inválido em UTF-8.", section_index=index) from exc
        sections.append(_Section(index, decoded, kind, flags, address, offset, size))
    return sections


def inspect_elf_bytes(binary: bytes, *, max_file_bytes: int) -> dict[str, Any]:
    sections = _parse_sections(binary, max_file_bytes)
    name_counts = Counter(section.name for section in sections)
    return {
        "format": "elf",
        "architecture": "x86-64",
        "dialect": "x86-64-intel",
        "file_size": len(binary),
        "file_sha256": hashlib.sha256(binary).hexdigest(),
        "sections": [
            {
                "index": section.index,
                "name": section.name,
                "flags": f"0x{section.flags:x}",
                "virtual_address": f"0x{section.address:x}",
                "file_offset": section.offset,
                "byte_count": section.size,
                "executable": section.executable,
            }
            for section in sections
        ],
        "executable_sections": [
            section.name for section in sections
            if section.executable and section.kind != _SHT_NOBITS and section.size
            and section.name.strip() and name_counts[section.name] == 1
        ],
    }


def select_elf_section_region(
    binary: bytes, section_name: str, *, max_file_bytes: int, max_region_bytes: int,
) -> ELFSectionRegion:
    sections = _parse_sections(binary, max_file_bytes)
    matches = [section for section in sections if section.name == section_name]
    if not matches:
        raise ELFFormatError("section_not_found", "Seção ELF não encontrada.", section_name=section_name)
    if len(matches) > 1:
        raise ELFFormatError("ambiguous_section", "Há mais de uma seção ELF com esse nome.", section_name=section_name)
    section = matches[0]
    if not section.executable:
        raise ELFFormatError("section_not_executable", "A seção ELF não é executável.", section_name=section_name)
    if section.kind == _SHT_NOBITS or section.size == 0:
        raise ELFFormatError("empty_section_region", "A seção ELF não possui bytes no arquivo.", section_name=section_name)
    if section.size > max_region_bytes:
        raise ELFFormatError(
            "region_byte_limit_exceeded", "Seção ELF excede a cota de bytes da região.",
            requested=section.size, limit=max_region_bytes,
        )

    data = binary[section.offset:section.offset + section.size]
    return ELFSectionRegion(
        file_sha256=hashlib.sha256(binary).hexdigest(), file_size=len(binary),
        region_sha256=hashlib.sha256(data).hexdigest(), section_name=section.name,
        section_index=section.index, file_offset=section.offset, virtual_address=section.address,
        byte_count=section.size, flags=section.flags, data=data,
    )
