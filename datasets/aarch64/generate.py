"""Gera as listagens AArch64 a partir dos objetos relocáveis das fontes TA-10."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
import elftools
from elftools.elf.elffile import ELFFile

DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[1]
TARGET = "aarch64-linux-musl"
FLAGS = ("-O0", "-g0", "-ffreestanding", "-fno-sanitize=all", "-fno-stack-protector", "-fno-ident", "-c")
SYMBOL = "mix_telemetry"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def disassemble_object(path: Path) -> list[str]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_type"] != "ET_REL" or elf["e_machine"] != "EM_AARCH64":
            raise ValueError("Esperado objeto ELF relocável AArch64.")
        (symbol,) = elf.get_section_by_name(".symtab").get_symbol_by_name(SYMBOL)
        section = elf.get_section(symbol["st_shndx"])
        address, size = symbol["st_value"], symbol["st_size"]
        data = section.data()[address:address + size]

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    instructions = list(decoder.disasm(data, address))
    if not instructions or sum(item.size for item in instructions) != size:
        raise ValueError("Desmontagem incompleta do símbolo.")
    return [f"{item.mnemonic} {item.op_str}".rstrip() for item in instructions]


def generate() -> dict[Path, str]:
    zig = [sys.executable, "-m", "ziglang"]
    manifest = {
        "dialect": "aarch64-gnu",
        "license": "MIT",
        "symbol": SYMBOL,
        "target": TARGET,
        "compiler_version": subprocess.check_output([*zig, "version"], text=True).strip(),
        "compiler_flags": FLAGS,
        "disassembler": f"Capstone {capstone.__version__}",
        "elf_reader": f"pyelftools {elftools.__version__}",
        "fixtures": [],
    }
    outputs = {}
    with TemporaryDirectory() as directory:
        for version in (1, 2):
            name = f"telemetry_v{version}"
            source = Path("datasets/src") / f"{name}.c"
            artifact = Path(directory) / f"{name}.o"
            subprocess.run(
                [*zig, "cc", "-target", TARGET, *FLAGS, source, "-o", artifact],
                cwd=ROOT,
                check=True,
            )
            instructions = disassemble_object(artifact)
            text = "\n".join(instructions) + "\n"
            json_content = json.dumps(instructions, ensure_ascii=False, indent=2) + "\n"
            outputs[DIRECTORY / f"{name}.txt"] = text
            outputs[DIRECTORY / f"{name}.json"] = json_content
            manifest["fixtures"].append({
                "source": source.as_posix(),
                "source_sha256_lf": sha256((ROOT / source).read_bytes().replace(b"\r\n", b"\n")),
                "object_sha256": sha256(artifact.read_bytes()),
                "text_sha256_lf": sha256(text.encode("utf-8")),
                "json_sha256_lf": sha256(json_content.encode("utf-8")),
                "instruction_count": len(instructions),
            })
    outputs[DIRECTORY / "manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verifica a reprodução sem regravar as fixtures.")
    args = parser.parse_args()
    for path, content in generate().items():
        if args.check:
            if path.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Divergência na reprodução de {path.name}")
        else:
            path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
