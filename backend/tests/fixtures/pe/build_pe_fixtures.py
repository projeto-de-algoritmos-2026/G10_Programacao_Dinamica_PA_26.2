"""Gerador determinístico de fixtures PE32+ x86-64 benignas e inertes (TA-14).

Empacota os bytes de máquina x86-64 puramente aritméticos de linear_fold_v1 e
linear_fold_v2 (mesmo código benigno da TA-07, sem chamadas externas ou syscalls)
em binários PE32+ (AMD64) válidos conforme a especificação Microsoft PE/COFF,
conservados como dados inertes com permissão 0644 e sufixo .pe.bin.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
PE32_PLUS_MAGIC = 0x020B

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_BASE = 0x140000000

# Bytes exatos da seção .text de linear_fold_v1 (52 bytes, 19 instruções x86-64)
LINEAR_FOLD_V1_CODE = bytes.fromhex(
    "55"
    "4889e5"
    "897dec"
    "8975e8"
    "8955e4"
    "8b45ec"
    "83c007"
    "8945fc"
    "8b45e8"
    "0faf45e4"
    "8945f8"
    "8b45f8"
    "3145fc"
    "8b45e8"
    "83e803"
    "0145fc"
    "8b45fc"
    "5d"
    "c3"
)

# Bytes exatos da seção .text de linear_fold_v2 (58 bytes, 21 instruções x86-64)
LINEAR_FOLD_V2_CODE = bytes.fromhex(
    "55"
    "4889e5"
    "897dec"
    "8975e8"
    "8955e4"
    "8b45ec"
    "83c00b"
    "8945fc"
    "8b45e8"
    "0faf45e4"
    "8945f8"
    "8b45f8"
    "3145fc"
    "8b45e4"
    "83c005"
    "2945fc"
    "8b45e8"
    "0145fc"
    "8b45fc"
    "5d"
    "c3"
)

# Segunda região executável benigna (.altcode): push rbp; mov rbp, rsp; add eax, 5; pop rbp; ret
ALT_CODE_SNIPPET = bytes.fromhex("554889e583c0055dc3")


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_pe64_binary(
    sections: list[tuple[str, bytes, int]],
    *,
    image_base: int = IMAGE_BASE,
) -> bytes:
    """Constrói um arquivo PE32+ x86-64 mínimo, válido e determinístico.

    Args:
        sections: Lista de tuplas (nome_max_8_chars, bytes_efetivos, characteristics).
        image_base: Endereço base preferencial da imagem (padrão 0x140000000).
    """
    e_lfanew = 0x80
    num_sections = len(sections)
    size_of_optional_header = 240  # 112 bytes padrão PE32+ + 16 data directories (128 bytes)
    headers_raw_end = e_lfanew + 4 + 20 + size_of_optional_header + num_sections * 40
    size_of_headers = _align_up(headers_raw_end, FILE_ALIGNMENT)

    section_headers = bytearray()
    section_bodies = bytearray()

    cur_rva = SECTION_ALIGNMENT
    cur_raw_ptr = size_of_headers
    entry_rva = 0
    base_of_code = SECTION_ALIGNMENT
    size_of_code = 0
    size_of_init_data = 0

    for name, data, characteristics in sections:
        name_bytes = name.encode("ascii")
        if len(name_bytes) > 8:
            raise ValueError(f"Nome de seção PE excede 8 bytes: {name!r}")
        name_padded = name_bytes.ljust(8, b"\x00")

        virtual_size = len(data)
        raw_size = _align_up(max(virtual_size, 1), FILE_ALIGNMENT) if virtual_size > 0 else 0
        padded_data = data.ljust(raw_size, b"\x00")

        if characteristics & IMAGE_SCN_MEM_EXECUTE and entry_rva == 0:
            entry_rva = cur_rva
            base_of_code = cur_rva
        if characteristics & IMAGE_SCN_CNT_CODE:
            size_of_code += raw_size
        if characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA:
            size_of_init_data += raw_size

        section_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name_padded,
                virtual_size,
                cur_rva,
                raw_size,
                cur_raw_ptr if raw_size > 0 else 0,
                0,  # PointerToRelocations
                0,  # PointerToLinenumbers
                0,  # NumberOfRelocations
                0,  # NumberOfLinenumbers
                characteristics,
            )
        )
        section_bodies.extend(padded_data)

        cur_raw_ptr += raw_size
        cur_rva += _align_up(max(virtual_size, 1), SECTION_ALIGNMENT)

    size_of_image = cur_rva

    # 1) Cabeçalho DOS (64 bytes + padding até e_lfanew = 0x80)
    dos_header = bytearray(e_lfanew)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    # 2) Assinatura PE + COFF File Header (20 bytes)
    pe_sig = b"PE\x00\x00"
    coff_header = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_AMD64,
        num_sections,
        0,  # TimeDateStamp = 0 para determinismo
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        size_of_optional_header,
        IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE,
    )

    # 3) Optional Header PE32+ (112 bytes + 16 Data Directories zerados)
    optional_header = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        PE32_PLUS_MAGIC,
        14,  # MajorLinkerVersion
        0,   # MinorLinkerVersion
        size_of_code,
        size_of_init_data,
        0,   # SizeOfUninitializedData
        entry_rva,
        base_of_code,
        image_base,
        SECTION_ALIGNMENT,
        FILE_ALIGNMENT,
        6,   # MajorOperatingSystemVersion
        0,   # MinorOperatingSystemVersion
        0,   # MajorImageVersion
        0,   # MinorImageVersion
        6,   # MajorSubsystemVersion
        0,   # MinorSubsystemVersion
        0,   # Win32VersionValue
        size_of_image,
        size_of_headers,
        0,   # CheckSum
        3,   # Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI
        0,   # DllCharacteristics
        0x100000,  # SizeOfStackReserve
        0x1000,    # SizeOfStackCommit
        0x100000,  # SizeOfHeapReserve
        0x1000,    # SizeOfHeapCommit
        0,         # LoaderFlags
        16,        # NumberOfRvaAndSizes
    )
    data_directories = b"\x00" * (16 * 8)

    header_block = bytearray()
    header_block.extend(dos_header)
    header_block.extend(pe_sig)
    header_block.extend(coff_header)
    header_block.extend(optional_header)
    header_block.extend(data_directories)
    header_block.extend(section_headers)
    assert len(header_block) <= size_of_headers
    header_block.extend(b"\x00" * (size_of_headers - len(header_block)))

    return bytes(header_block + section_bodies)


def generate_all() -> dict[str, object]:
    """Gera e persiste as fixtures PE32+ benignas inertes e seu manifesto."""
    exec_flags = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    rdata_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

    specs = [
        (
            "linear_fold_v1",
            [
                (".text", LINEAR_FOLD_V1_CODE, exec_flags),
                (".rdata", b"ThreatAlign benign PE32+ fixture v1\x00", rdata_flags),
                (".altcode", ALT_CODE_SNIPPET, exec_flags),
            ],
        ),
        (
            "linear_fold_v2",
            [
                (".text", LINEAR_FOLD_V2_CODE, exec_flags),
                (".rdata", b"ThreatAlign benign PE32+ fixture v2\x00", rdata_flags),
                (".altcode", ALT_CODE_SNIPPET, exec_flags),
            ],
        ),
    ]

    manifest_entries: dict[str, object] = {}
    for name, sec_list in specs:
        pe_bytes = build_pe64_binary(sec_list)
        out_path = FIXTURES_DIR / f"{name}.pe.bin"
        out_path.write_bytes(pe_bytes)
        os.chmod(out_path, 0o644)
        manifest_entries[name] = {
            "file": out_path.name,
            "format": "pe",
            "architecture": "x86-64",
            "file_size": len(pe_bytes),
            "file_sha256": hashlib.sha256(pe_bytes).hexdigest(),
            "file_mode": oct(out_path.stat().st_mode & 0o777),
            "image_base": f"0x{IMAGE_BASE:x}",
            "sections": [
                {
                    "name": sec_name,
                    "byte_count": len(sec_bytes),
                    "region_sha256": hashlib.sha256(sec_bytes).hexdigest(),
                    "executable": bool(flags & IMAGE_SCN_MEM_EXECUTE),
                }
                for sec_name, sec_bytes, flags in sec_list
            ],
        }

    manifest = {
        "description": "Fixtures PE32+ x86-64 benignas e inertes para a TA-14.",
        "fixtures": manifest_entries,
    }
    (FIXTURES_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


if __name__ == "__main__":
    generate_all()
    print("Fixtures PE32+ geradas com sucesso.")
