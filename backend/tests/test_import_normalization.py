"""Testes de importação textual/JSON e normalização (TA-04)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.analysis import (
    ThreatAlignError,
    classify_operand,
    import_sequence,
    normalize_sequence,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ta01-align.json"


def test_empty_text_and_json_inputs() -> None:
    seq_text = import_sequence(side="a", fmt="text", content="")
    seq_json = import_sequence(side="b", fmt="json", content=[])

    assert seq_text.length == 0
    assert seq_json.length == 0
    assert seq_text.sha256 == seq_json.sha256
    assert normalize_sequence(seq_text, "literal", side="a") == ()
    assert normalize_sequence(seq_json, "operand_types", side="b") == ()
    assert normalize_sequence(seq_json, "opcode", side="b") == ()


def test_text_and_json_equivalence_and_source_positions() -> None:
    text_content = (
        "; comentário inicial\r\n"
        "\r\n"
        "  mov   eax ,  10 ; carrega imediato\r\n"
        "ADD\tEAX,\t5\n"
        "   ; outro comentário\n"
        "RET\n"
    )
    json_content = [
        "  mov   eax ,  10 ; carrega imediato",
        "ADD\tEAX,\t5",
        "RET",
    ]

    seq_text = import_sequence(side="a", fmt="text", content=text_content)
    seq_json = import_sequence(side="b", fmt="json", content=json_content)

    assert seq_text.length == 3
    assert seq_json.length == 3
    assert seq_text.sha256 == seq_json.sha256

    # Preservação exata de originais e posições
    assert [i.original for i in seq_text.instructions] == json_content
    assert [i.source_position for i in seq_text.instructions] == [
        {"line": 3},
        {"line": 4},
        {"line": 6},
    ]
    assert [i.source_position for i in seq_json.instructions] == [
        {"element_index": 0},
        {"element_index": 1},
        {"element_index": 2},
    ]

    for mode in ("literal", "operand_types", "opcode"):
        norm_text = normalize_sequence(seq_text, mode, side="a")  # type: ignore[arg-type]
        norm_json = normalize_sequence(seq_json, mode, side="b")  # type: ignore[arg-type]
        assert [n.token for n in norm_text] == [n.token for n in norm_json]


def test_mov_eax_10_vs_mov_ebx_20_across_modes() -> None:
    seq_a = import_sequence(side="a", fmt="text", content="MOV EAX, 10")
    seq_b = import_sequence(side="b", fmt="text", content="MOV EBX, 20")

    lit_a = normalize_sequence(seq_a, "literal", side="a")[0].token
    lit_b = normalize_sequence(seq_b, "literal", side="b")[0].token
    assert lit_a == "MOV EAX, 10"
    assert lit_b == "MOV EBX, 20"
    assert lit_a != lit_b

    typed_a = normalize_sequence(seq_a, "operand_types", side="a")[0].token
    typed_b = normalize_sequence(seq_b, "operand_types", side="b")[0].token
    assert typed_a == typed_b == "MOV REG, IMM"

    op_a = normalize_sequence(seq_a, "opcode", side="a")[0].token
    op_b = normalize_sequence(seq_b, "opcode", side="b")[0].token
    assert op_a == op_b == "MOV"


def test_prefixes_in_all_normalization_modes() -> None:
    seq = import_sequence(
        side="a",
        fmt="json",
        content=[
            "  lock   xadd   qword ptr [rax + 8] ,  rcx ; atomico",
            "repnz scasb",
        ],
    )
    lit = [n.token for n in normalize_sequence(seq, "literal", side="a")]
    typed = [n.token for n in normalize_sequence(seq, "operand_types", side="a")]
    op = [n.token for n in normalize_sequence(seq, "opcode", side="a")]

    assert lit == ["LOCK XADD QWORD PTR [RAX + 8], RCX", "REPNZ SCASB"]
    assert typed == ["XADD MEM, REG", "SCASB"]
    assert op == ["XADD", "SCASB"]


def test_operand_classification_registers_immediates_and_memory() -> None:
    for reg in (
        "eax", "RAX", "al", "ah", "sil", "bpl", "r8", "r15d", "r9b", "r12w",
        "rip", "eip", "ip", "fs", "gs", "xmm0", "xmm31", "ymm15", "zmm31",
    ):
        assert classify_operand(reg) == "REG", reg

    for imm in ("0", "42", "+10", "-5", "0x0", "0x28", "+0XFF", "-0x1a"):
        assert classify_operand(imm) == "IMM", imm

    for mem in (
        "[rax]",
        "[rbp - 0x10]",
        "BYTE PTR [rsi]",
        "dword ptr [rsp + rcx*4 + 8]",
        "QWORD PTR fs:[0x28]",
        "fs:[0x28]",
        "xmmword ptr [rbx]",
        "zmmword ptr gs:[rax + 64]",
    ):
        assert classify_operand(mem) == "MEM", mem

    for unsupported in ("alvo", "[]", "[   ]", "[[rax]]", "0x", "0xGG", "rax+1", "xmm32"):
        assert classify_operand(unsupported) is None, unsupported


def test_ta01_fixtures_hashes_tokens_and_unsupported_operand() -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    # 1) global_with_insertion
    case_global = next(f for f in fixtures if f["case"] == "global_with_insertion")
    req = case_global["request"]
    exp = case_global["expected_response"]

    for side in ("a", "b"):
        seq = import_sequence(
            side=side,
            fmt=req[side]["format"],
            content=req[side]["content"],
        )
        assert seq.sha256 == exp["inputs"][side]["sha256"]
        assert seq.length == exp["inputs"][side]["length"]
        norm = normalize_sequence(seq, req["normalization"], side=side)
        assert [n.token for n in norm] == [
            inst["token"] for inst in exp["inputs"][side]["instructions"]
        ]

    # 2) local_without_positive_alignment
    case_local = next(
        f for f in fixtures if f["case"] == "local_without_positive_alignment"
    )
    for side in ("a", "b"):
        seq = import_sequence(
            side=side,
            fmt=case_local["request"][side]["format"],
            content=case_local["request"][side]["content"],
        )
        assert seq.sha256 == case_local["expected_response"]["inputs"][side]["sha256"]

    # 3) unsupported_typed_operand
    case_err = next(f for f in fixtures if f["case"] == "unsupported_typed_operand")
    seq_err = import_sequence(
        side="a",
        fmt=case_err["request"]["a"]["format"],
        content=case_err["request"]["a"]["content"],
    )
    # Aceito em literal e opcode
    assert normalize_sequence(seq_err, "literal", side="a")[0].token == "CALL ALVO"
    assert normalize_sequence(seq_err, "opcode", side="a")[0].token == "CALL"

    # Recusado em operand_types com erro exatamente igual à fixture TA-01
    with pytest.raises(ThreatAlignError) as exc_info:
        normalize_sequence(seq_err, "operand_types", side="a")
    assert exc_info.value.to_payload() == case_err["expected_response"]


def test_json_rejects_empty_comment_only_and_multiline_elements() -> None:
    for bad_list, expected_idx in [
        (["MOV EAX, 1", ""], 1),
        (["   ; só comentário"], 0),
        (["MOV EAX, 1\nRET"], 0),
        (["NOP", "RET\r\n"], 1),
    ]:
        with pytest.raises(ThreatAlignError) as exc_info:
            import_sequence(side="b", fmt="json", content=bad_list)
        assert exc_info.value.code == "invalid_instruction"
        assert exc_info.value.field == "b.content"
        assert exc_info.value.source_position == {"element_index": expected_idx}


def test_invalid_instruction_syntax_errors() -> None:
    bad_lines = [
        "MOV [RAX, EBX",       # colchete não fechado
        "MOV RAX], EBX",      # colchete extra
        "MOV EAX, ",          # operando vazio no final
        "MOV , EAX",          # operando vazio no início
        "0x401000: MOV EAX",  # endereço/rótulo não removido
        "LOCK REP MOVSB",     # dois prefixos explícitos
    ]
    for line in bad_lines:
        with pytest.raises(ThreatAlignError) as exc_info:
            import_sequence(side="a", fmt="text", content=line)
        assert exc_info.value.code == "invalid_instruction", line
        assert exc_info.value.field == "a.content"
        assert exc_info.value.source_position == {"line": 1}


def test_instruction_count_and_byte_size_limits() -> None:
    # Excesso de contagem
    with pytest.raises(ThreatAlignError) as exc_count:
        import_sequence(
            side="a",
            fmt="json",
            content=["NOP"] * 5,
            max_instructions=4,
        )
    assert exc_count.value.code == "instruction_count_limit_exceeded"
    assert exc_count.value.details == {"requested": 5, "limit": 4}
    assert exc_count.value.source_position == {"element_index": 4}

    # Excesso de bytes UTF-8 (incluindo comentário com acento multibyte)
    long_line = "NOP ; " + ("é" * 130)  # 6 + 260 = 266 bytes UTF-8
    with pytest.raises(ThreatAlignError) as exc_size:
        import_sequence(
            side="b",
            fmt="text",
            content=f"RET\n{long_line}",
            max_instruction_bytes=256,
        )
    assert exc_size.value.code == "instruction_size_limit_exceeded"
    assert exc_size.value.field == "b.content"
    assert exc_size.value.source_position == {"line": 2}
    assert exc_size.value.details == {
        "requested": len(long_line.encode("utf-8")),
        "limit": 256,
    }
