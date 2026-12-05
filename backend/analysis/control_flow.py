"""Grafo intraprocedural para uma listagem x86-64 delimitada."""

import re
from dataclasses import dataclass

from backend.analysis.errors import ThreatAlignError
from backend.analysis.importer import parse_instruction
from backend.analysis.models import DEFAULT_MAX_INSTRUCTION_BYTES
from backend.analysis.normalizer import classify_operand

_ADDRESS = re.compile(r"0[xX][0-9A-Fa-f]{1,16}")
_CONDITIONAL = frozenset(
    ("JA", "JAE", "JB", "JBE", "JC", "JE", "JG", "JGE", "JL", "JLE", "JNA", "JNAE", "JNB",
     "JNBE", "JNC", "JNE", "JNG", "JNGE", "JNL", "JNLE", "JNO", "JNP", "JNS", "JNZ", "JO",
     "JP", "JPE", "JPO", "JS", "JZ", "JCXZ", "JECXZ", "JRCXZ", "LOOP", "LOOPE", "LOOPNE",
     "LOOPNZ", "LOOPZ")
)
_RETURN = frozenset(("RET", "RETQ", "RETF", "IRET", "IRETD", "IRETQ"))
_TERMINATORS = _CONDITIONAL | _RETURN | {"JMP", "JMPQ"}


@dataclass(frozen=True, slots=True)
class GraphLimits:
    instructions: int = 256
    blocks: int = 64
    edges: int = 128


@dataclass(frozen=True, slots=True)
class Instruction:
    address: int
    size: int
    original: str
    mnemonic: str
    target: int | None

    @property
    def end(self) -> int:
        return self.address + self.size


def _invalid(field: str, message: str) -> ThreatAlignError:
    return ThreatAlignError(code="invalid_control_flow", message=message, field=field)


def _address(value: object, field: str) -> int:
    if not isinstance(value, str) or _ADDRESS.fullmatch(value) is None:
        raise _invalid(field, "Informe um endereço hexadecimal de 64 bits com prefixo 0x.")
    return int(value, 16)


def _enforce_limit(field: str, requested: int, limit: int) -> None:
    if requested > limit:
        raise ThreatAlignError(
            code="control_flow_limit_exceeded",
            message="O grafo excede a cota para este campo.",
            field=field,
            details={"requested": requested, "limit": limit},
        )


def _parse_instructions(records: list, start: int, end: int) -> list[Instruction]:
    instructions: list[Instruction] = []
    previous_end = start
    for index, record in enumerate(records):
        field = f"instructions.{index}"
        if not isinstance(record, dict) or record.keys() != {"address", "size", "instruction"}:
            raise _invalid(field, "Informe address, size e instruction para cada instrução.")
        address = _address(record["address"], f"{field}.address")
        size = record["size"]
        original = record["instruction"]
        if type(size) is not int or not 1 <= size <= 15:
            raise _invalid(f"{field}.size", "O tamanho da instrução x86-64 deve estar entre 1 e 15 bytes.")
        if (
            not isinstance(original, str) or "\r" in original or "\n" in original
            or len(original.encode("utf-8", errors="surrogatepass")) > DEFAULT_MAX_INSTRUCTION_BYTES
            or any(0xD800 <= ord(char) <= 0xDFFF for char in original)
        ):
            raise _invalid(f"{field}.instruction", "Informe uma instrução textual de até 256 bytes.")
        if address < previous_end or address + size > end or (index == 0 and address != start):
            raise _invalid(f"{field}.address", "Use instruções ordenadas, sem sobreposição, a partir do início da função.")
        parsed = parse_instruction(original, index=index, field=f"{field}.instruction", source_position=None)
        target = None
        if parsed.mnemonic in _TERMINATORS - _RETURN:
            if len(parsed.operands) != 1:
                raise _invalid(f"{field}.instruction", "Um salto requer exatamente um operando.")
            operand = parsed.operands[0]
            if _ADDRESS.fullmatch(operand):
                target = int(operand, 16)
            elif parsed.mnemonic in _CONDITIONAL or classify_operand(operand) not in ("REG", "MEM"):
                raise _invalid(f"{field}.instruction", "Use um endereço para saltos diretos ou um operando indireto válido.")
        instructions.append(Instruction(address, size, original, parsed.mnemonic, target))
        previous_end = address + size
    return instructions


def build_control_flow(payload: object, *, limits: GraphLimits = GraphLimits()) -> dict:
    if not isinstance(payload, dict) or payload.keys() != {"start", "end", "instructions"}:
        raise _invalid("function", "Informe start, end e instructions.")
    start, end = _address(payload["start"], "start"), _address(payload["end"], "end")
    if start >= end:
        raise _invalid("end", "O fim exclusivo deve ser maior que o início da função.")
    records = payload["instructions"]
    if not isinstance(records, list) or not records:
        raise _invalid("instructions", "A função deve conter pelo menos uma instrução.")
    _enforce_limit("instructions", len(records), limits.instructions)
    instructions = _parse_instructions(records, start, end)
    addresses = {instruction.address for instruction in instructions}
    leaders = {start}
    previous = instructions[0]
    for index, instruction in enumerate(instructions):
        if index and (previous.end != instruction.address or previous.mnemonic in _TERMINATORS):
            leaders.add(instruction.address)
        if instruction.target is not None and start <= instruction.target < end:
            if instruction.target not in addresses:
                raise _invalid("instructions", "Um destino interno não coincide com o início de uma instrução.")
            leaders.add(instruction.target)
        previous = instruction
    _enforce_limit("blocks", len(leaders), limits.blocks)

    blocks: list[list[Instruction]] = []
    for instruction in instructions:
        if instruction.address in leaders:
            blocks.append([])
        blocks[-1].append(instruction)

    edges = []
    for block in blocks:
        source, tail = hex(block[0].address), block[-1]
        if tail.mnemonic in _RETURN:
            edges.append({"source": source, "target": None, "kind": "return"})
            continue
        if tail.mnemonic in _TERMINATORS:
            if tail.target is None:
                kind, target = "indirect", None
            else:
                kind = "branch" if tail.target in addresses else "external"
                target = hex(tail.target)
            edges.append({"source": source, "target": target, "kind": kind})
        if tail.mnemonic not in {"JMP", "JMPQ"} and tail.end in leaders:
            edges.append({"source": source, "target": hex(tail.end), "kind": "fallthrough"})
    _enforce_limit("edges", len(edges), limits.edges)
    return {
        "start": hex(start),
        "end": hex(end),
        "blocks": [
            {
                "start": hex(block[0].address),
                "end": hex(block[-1].end),
                "instructions": [
                    {"address": hex(item.address), "size": item.size, "instruction": item.original}
                    for item in block
                ],
            }
            for block in blocks
        ],
        "edges": edges,
    }
