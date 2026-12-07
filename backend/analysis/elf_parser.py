"""Validação e seleção de seções ELF64 little-endian x86-64."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from struct import Struct
from typing import Any

_HEADER = Struct("<16sHHIQQQIHHHHHH")
_SECTION = Struct("<IIQQQQIIQQ")
_SYMBOL = Struct("<IBBHQQ")
_MAX_SECTIONS = 4096
_MAX_NAME_BYTES = 1024
_MAX_SYMBOL_NAME_BYTES = 256
_MAX_SYMBOLS_INSPECTED = 8192
_MAX_FUNCTIONS_LISTED = 128
_FUNCTION_ID = re.compile(r"([1-9][0-9]{0,3}):([1-9][0-9]{0,6})")
_ET_REL = 1
_SHN_XINDEX = 0xFFFF
_SHF_EXECINSTR = 0x4
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_NOBITS = 8
_SHT_DYNSYM = 11
_STT_FUNC = 2
_SYMBOL_TABLE_KINDS = {_SHT_SYMTAB: "SHT_SYMTAB", _SHT_DYNSYM: "SHT_DYNSYM"}


def valid_elf_section_name(name: str) -> bool:
    """Valida um nome representável no seletor da API e no worker."""
    try:
        return 0 < len(name.encode("utf-8")) <= _MAX_NAME_BYTES and "\x00" not in name
    except UnicodeEncodeError:
        return False


def valid_elf_function_id(function_id: str) -> bool:
    return _FUNCTION_ID.fullmatch(function_id) is not None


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
    link: int
    entry_size: int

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
    function: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class _Function:
    name: str
    section: _Section
    table: _Section
    symbol_index: int
    relative_offset: int
    size: int

    def metadata(self) -> dict[str, Any]:
        address = self.section.address + self.relative_offset
        return {
            "id": f"{self.table.index}:{self.symbol_index}",
            "name": self.name,
            "section_index": self.section.index,
            "virtual_address_start": f"0x{address:x}",
            "virtual_address_end": f"0x{address + self.size:x}",
            "byte_count": self.size,
            "boundary_source": {
                "kind": _SYMBOL_TABLE_KINDS[self.table.kind],
                "table_index": self.table.index,
                "symbol_index": self.symbol_index,
            },
        }


def _parse_sections(binary: bytes, max_file_bytes: int) -> tuple[int, list[_Section]]:
    if len(binary) > max_file_bytes:
        raise ELFFormatError(
            "file_size_limit_exceeded", "Arquivo ELF excede a cota de bytes.",
            requested=len(binary), limit=max_file_bytes,
        )
    if len(binary) < _HEADER.size or binary[:4] != b"\x7fELF":
        raise ELFFormatError("invalid_elf_format", "Cabeçalho ELF ausente ou truncado.")

    ident, file_type, machine, version, _, _, table, _, header_size, _, _, entry_size, count, names = (
        _HEADER.unpack_from(binary)
    )
    if ident[4:6] != b"\x02\x01" or machine != 62:
        raise ELFFormatError("unsupported_architecture", "Esperado ELF64 x86-64 little-endian.")
    if ident[6] != 1 or version != 1 or header_size != _HEADER.size or file_type not in (1, 2, 3):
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
        name, kind, flags, address, offset, size, link, _, _, section_entry_size = _SECTION.unpack_from(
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
        sections.append(_Section(index, decoded, kind, flags, address, offset, size, link, section_entry_size))
    return file_type, sections


def _symbol_strings(binary: bytes, table: _Section, sections: dict[int, _Section]) -> _Section | None:
    if table.kind not in _SYMBOL_TABLE_KINDS or table.entry_size != _SYMBOL.size or table.size % _SYMBOL.size:
        return None
    strings = sections.get(table.link)
    if strings is None or strings.kind != _SHT_STRTAB or not strings.size:
        return None
    if binary[strings.offset] != 0 or binary[strings.offset + strings.size - 1] != 0:
        return None
    return strings


def _read_function(
    binary: bytes, file_type: int, sections: dict[int, _Section],
    table: _Section, strings: _Section, symbol_index: int,
) -> _Function | None:
    name, info, _, section_index, value, size = _SYMBOL.unpack_from(
        binary, table.offset + symbol_index * _SYMBOL.size,
    )
    if info & 0xF != _STT_FUNC or not size or not 0 < name < strings.size:
        return None
    section = sections.get(section_index)
    if section is None or not section.executable or section.kind == _SHT_NOBITS:
        return None

    offset = value if file_type == _ET_REL else value - section.address
    if offset < 0 or offset + size > section.size:
        return None

    start = strings.offset + name
    end = binary.find(b"\x00", start, min(strings.offset + strings.size, start + _MAX_SYMBOL_NAME_BYTES + 1))
    if end <= start:
        return None
    try:
        decoded = binary[start:end].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return _Function(decoded, section, table, symbol_index, offset, size)


def _inspect_functions(
    binary: bytes, file_type: int, sections: list[_Section], selectable: set[int],
) -> tuple[list[dict[str, Any]], bool]:
    by_index = {section.index: section for section in sections}
    # Prefira o símbolo da tabela completa quando ambas descrevem o mesmo recorte.
    tables = sorted(
        (section for section in sections if section.kind in _SYMBOL_TABLE_KINDS),
        key=lambda table: table.kind != _SHT_SYMTAB,
    )
    functions = []
    seen: set[tuple[int, int, int, str]] = set()
    scanned = 0
    for table in tables:
        strings = _symbol_strings(binary, table, by_index)
        if strings is None:
            continue
        for index in range(1, table.size // _SYMBOL.size):
            if scanned == _MAX_SYMBOLS_INSPECTED:
                return functions, True
            scanned += 1
            function = _read_function(binary, file_type, by_index, table, strings, index)
            if function is None or function.section.index not in selectable:
                continue
            key = (function.section.index, function.relative_offset, function.size, function.name)
            if key in seen:
                continue
            if len(functions) == _MAX_FUNCTIONS_LISTED:
                return functions, True
            seen.add(key)
            functions.append(function.metadata())
    return functions, False


def _select_function(
    binary: bytes, file_type: int, sections: list[_Section], section: _Section, function_id: str,
) -> _Function:
    match = _FUNCTION_ID.fullmatch(function_id)
    if match is not None:
        table_index, symbol_index = map(int, match.groups())
        by_index = {item.index: item for item in sections}
        table = by_index.get(table_index)
        if table is not None and symbol_index < table.size // _SYMBOL.size:
            strings = _symbol_strings(binary, table, by_index)
            if strings is not None:
                function = _read_function(binary, file_type, by_index, table, strings, symbol_index)
                if function is not None and function.section.index == section.index:
                    return function
    raise ELFFormatError(
        "function_not_found", "A função solicitada não tem fronteiras verificáveis nessa seção ELF.",
        function_id=function_id, section_name=section.name,
    )


def inspect_elf_bytes(binary: bytes, *, max_file_bytes: int) -> dict[str, Any]:
    file_type, sections = _parse_sections(binary, max_file_bytes)
    name_counts = Counter(section.name for section in sections)
    selectable = [
        section for section in sections
        if section.executable and section.kind != _SHT_NOBITS and section.size
        and section.name.strip() and name_counts[section.name] == 1
    ]
    functions, truncated = _inspect_functions(binary, file_type, sections, {item.index for item in selectable})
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
        "executable_sections": [section.name for section in selectable],
        "functions": functions,
        "functions_truncated": truncated,
    }


def select_elf_section_region(
    binary: bytes, section_name: str, *, max_file_bytes: int, max_region_bytes: int,
    function_id: str | None = None,
) -> ELFSectionRegion:
    file_type, sections = _parse_sections(binary, max_file_bytes)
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
    function = None
    relative_offset = 0
    size = section.size
    if function_id is not None:
        function = _select_function(binary, file_type, sections, section, function_id)
        relative_offset = function.relative_offset
        size = function.size
    if size > max_region_bytes:
        raise ELFFormatError(
            "region_byte_limit_exceeded", "Recorte ELF excede a cota de bytes da região.",
            requested=size, limit=max_region_bytes,
        )

    offset = section.offset + relative_offset
    data = binary[offset:offset + size]
    return ELFSectionRegion(
        file_sha256=hashlib.sha256(binary).hexdigest(), file_size=len(binary),
        region_sha256=hashlib.sha256(data).hexdigest(), section_name=section.name,
        section_index=section.index, file_offset=offset, virtual_address=section.address + relative_offset,
        byte_count=size, flags=section.flags, data=data,
        function=None if function is None else function.metadata(),
    )
