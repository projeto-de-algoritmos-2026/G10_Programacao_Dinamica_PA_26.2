"""Validador e leitor estrito de cabeçalhos e seções PE32+ x86-64 em Python puro (TA-14).

Trata todos os bytes de entrada exclusivamente como dados inertes e verifica
assinaturas, arquitetura AMD64/PE32+, limites de arquivo, flag de execução e
limites da seção antes de qualquer desmontagem.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Any

IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x020B
PE32_MAGIC = 0x010B

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

DEFAULT_MAX_FILE_BYTES = 1_048_576
DEFAULT_MAX_REGION_BYTES = 16_384


class PEFormatError(Exception):
    """Erro estruturado de validação de formato, arquitetura, seção ou cota PE."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = {} if details is None else details


@dataclass(frozen=True, slots=True)
class PESectionInfo:
    """Metadados validados de uma seção PE."""

    index: int
    name: str
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)


@dataclass(frozen=True, slots=True)
class PESectionRegion:
    """Região executável validada e pronta para desmontagem."""

    file_sha256: str
    file_size: int
    image_base: int
    section_index: int
    section_name: str
    file_offset: int
    virtual_address: int
    byte_count: int
    region_sha256: str
    characteristics: int
    data: bytes


def _decode_section_name(raw_name: bytes) -> str:
    return raw_name.split(b"\x00", maxsplit=1)[0].decode("ascii", errors="replace")


def _parse_pe_headers(
    raw_bytes: bytes,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[str, int, int, tuple[PESectionInfo, ...]]:
    file_size = len(raw_bytes)
    if file_size > max_file_bytes:
        raise PEFormatError(
            "file_size_limit_exceeded",
            f"Arquivo possui {file_size} bytes, acima do limite de {max_file_bytes} bytes.",
            details={"requested": file_size, "limit": max_file_bytes},
        )

    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if file_size < 64 or raw_bytes[:2] != b"MZ":
        raise PEFormatError(
            "invalid_pe_format",
            "Arquivo não possui assinatura DOS válida ('MZ').",
            details={"file_size": file_size, "file_sha256": file_sha256},
        )

    e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
    if e_lfanew < 64 or e_lfanew + 24 > file_size:
        raise PEFormatError(
            "invalid_pe_format",
            "Offset do cabeçalho PE (e_lfanew) está fora dos limites do arquivo.",
            details={"e_lfanew": e_lfanew, "file_size": file_size},
        )

    if raw_bytes[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PEFormatError(
            "invalid_pe_format",
            "Arquivo não possui assinatura PE válida ('PE\\0\\0').",
            details={"file_size": file_size, "file_sha256": file_sha256},
        )

    coff_offset = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _sym_cnt, size_opt, _chars = struct.unpack_from(
        "<HHIIIHH",
        raw_bytes,
        coff_offset,
    )

    opt_offset = coff_offset + 20
    if size_opt < 2 or opt_offset + size_opt > file_size:
        raise PEFormatError(
            "invalid_pe_format",
            "Cabeçalho opcional PE ausente ou truncado.",
            details={"size_of_optional_header": size_opt, "file_size": file_size},
        )

    opt_magic = struct.unpack_from("<H", raw_bytes, opt_offset)[0]
    if machine != IMAGE_FILE_MACHINE_AMD64 or opt_magic != PE32_PLUS_MAGIC:
        if opt_magic not in (PE32_MAGIC, PE32_PLUS_MAGIC) and machine == IMAGE_FILE_MACHINE_AMD64:
            raise PEFormatError(
                "invalid_pe_format",
                f"Magic do cabeçalho opcional PE inválido: 0x{opt_magic:x}.",
                details={"optional_magic": f"0x{opt_magic:x}"},
            )
        raise PEFormatError(
            "unsupported_architecture",
            "Apenas binários PE32+ x86-64 (IMAGE_FILE_MACHINE_AMD64) são suportados.",
            details={
                "machine": f"0x{machine:04x}",
                "expected_machine": f"0x{IMAGE_FILE_MACHINE_AMD64:04x}",
                "optional_magic": f"0x{opt_magic:04x}",
            },
        )

    if size_opt < 112:
        raise PEFormatError(
            "invalid_pe_format",
            "Cabeçalho opcional PE32+ menor que 112 bytes.",
            details={"size_of_optional_header": size_opt},
        )

    image_base = struct.unpack_from("<Q", raw_bytes, opt_offset + 24)[0]

    sec_table_offset = opt_offset + size_opt
    sec_table_end = sec_table_offset + num_sections * 40
    if sec_table_end > file_size:
        raise PEFormatError(
            "invalid_pe_format",
            "Tabela de seções PE extrapolou o tamanho do arquivo.",
            details={
                "number_of_sections": num_sections,
                "section_table_end": sec_table_end,
                "file_size": file_size,
            },
        )

    sections: list[PESectionInfo] = []
    for idx in range(num_sections):
        off = sec_table_offset + idx * 40
        raw_name, v_size, v_addr, raw_size, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
            "<8sIIIIIIHHI",
            raw_bytes,
            off,
        )
        sections.append(
            PESectionInfo(
                index=idx,
                name=_decode_section_name(raw_name),
                virtual_size=v_size,
                virtual_address=v_addr,
                size_of_raw_data=raw_size,
                pointer_to_raw_data=raw_ptr,
                characteristics=sec_chars,
            )
        )

    return file_sha256, file_size, image_base, tuple(sections)


def inspect_pe_bytes(
    raw_bytes: bytes,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Inspeciona cabeçalhos e seções de um PE32+ x86-64 sem executar código."""
    file_sha256, file_size, image_base, sections = _parse_pe_headers(
        raw_bytes,
        max_file_bytes=max_file_bytes,
    )
    return {
        "format": "pe",
        "architecture": "x86-64",
        "dialect": "x86-64-intel",
        "file_sha256": file_sha256,
        "file_size": file_size,
        "image_base": f"0x{image_base:x}",
        "sections": [
            {
                "index": sec.index,
                "name": sec.name,
                "virtual_address": f"0x{image_base + sec.virtual_address:x}",
                "virtual_size": sec.virtual_size,
                "file_offset": sec.pointer_to_raw_data,
                "raw_size": sec.size_of_raw_data,
                "characteristics": f"0x{sec.characteristics:08x}",
                "executable": sec.is_executable,
            }
            for sec in sections
        ],
        "executable_sections": [sec.name for sec in sections if sec.is_executable],
    }


def select_pe_section_region(
    raw_bytes: bytes,
    section_name: str,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_region_bytes: int = DEFAULT_MAX_REGION_BYTES,
) -> PESectionRegion:
    """Valida e seleciona os bytes efetivos de uma seção executável PE32+ x86-64."""
    file_sha256, file_size, image_base, sections = _parse_pe_headers(
        raw_bytes,
        max_file_bytes=max_file_bytes,
    )

    target: PESectionInfo | None = None
    for sec in sections:
        if sec.name == section_name:
            target = sec
            break

    if target is None:
        raise PEFormatError(
            "section_not_found",
            f"Seção '{section_name}' não encontrada no arquivo PE.",
            details={
                "requested_section": section_name,
                "available_sections": [sec.name for sec in sections if sec.name],
            },
        )

    if not target.is_executable:
        raise PEFormatError(
            "section_not_executable",
            f"A seção '{section_name}' não possui permissão de execução (IMAGE_SCN_MEM_EXECUTE).",
            details={
                "section_name": section_name,
                "section_index": target.index,
                "characteristics": f"0x{target.characteristics:08x}",
            },
        )

    raw_ptr = target.pointer_to_raw_data
    raw_size = target.size_of_raw_data
    virt_size = target.virtual_size

    if raw_ptr + raw_size > file_size:
        raise PEFormatError(
            "invalid_section_bounds",
            (
                f"Limites da seção '{section_name}' (offset={raw_ptr}, raw_size={raw_size}) "
                f"extrapolam os {file_size} bytes do arquivo."
            ),
            details={
                "section_name": section_name,
                "file_offset": raw_ptr,
                "raw_size": raw_size,
                "virtual_size": virt_size,
                "file_size": file_size,
            },
        )

    if raw_size == 0 or (virt_size == 0 and raw_size == 0):
        raise PEFormatError(
            "empty_section_region",
            f"A seção executável '{section_name}' está vazia (0 bytes).",
            details={"section_name": section_name, "section_index": target.index},
        )

    if virt_size > raw_size:
        raise PEFormatError(
            "invalid_section_bounds",
            (
                f"VirtualSize ({virt_size}) da seção '{section_name}' excede "
                f"SizeOfRawData ({raw_size}) disponível no arquivo."
            ),
            details={
                "section_name": section_name,
                "file_offset": raw_ptr,
                "raw_size": raw_size,
                "virtual_size": virt_size,
                "file_size": file_size,
            },
        )

    effective_size = virt_size if virt_size > 0 else raw_size
    if effective_size == 0:
        raise PEFormatError(
            "empty_section_region",
            f"A seção executável '{section_name}' está vazia (0 bytes).",
            details={"section_name": section_name, "section_index": target.index},
        )

    if effective_size > max_region_bytes:
        raise PEFormatError(
            "region_byte_limit_exceeded",
            (
                f"A seção '{section_name}' possui {effective_size} bytes, acima do "
                f"limite de {max_region_bytes} bytes para região desmontável."
            ),
            details={"requested": effective_size, "limit": max_region_bytes},
        )

    sec_bytes = raw_bytes[raw_ptr : raw_ptr + effective_size]
    va_start = image_base + target.virtual_address
    return PESectionRegion(
        file_sha256=file_sha256,
        file_size=file_size,
        image_base=image_base,
        section_index=target.index,
        section_name=section_name,
        file_offset=raw_ptr,
        virtual_address=va_start,
        byte_count=effective_size,
        region_sha256=hashlib.sha256(sec_bytes).hexdigest(),
        characteristics=target.characteristics,
        data=sec_bytes,
    )
