"""Compara lacunas lineares e afins em recortes sintéticos e no corpus TA-10."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from math import inf
from pathlib import Path

from backend.algorithms import ScoringConfig
from backend.analysis.importer import import_sequence
from backend.analysis.normalizer import normalize_sequence
from benchmarks.run_alignment import ALGORITHMS, SCORE_ALGORITHMS, write_csv
from datasets.run_experiments import load_manifest, verify_manifest_and_fixtures

GAP_OPEN = -4
GAP_EXTEND = -1


def score_affine(
    seq_a: Sequence[str],
    seq_b: Sequence[str],
    scoring: ScoringConfig,
    *,
    gap_open: int,
    gap_extend: int,
    local: bool,
) -> int:
    """Usa abertura + (comprimento - 1) × extensão para cada trecho de lacuna."""
    if not gap_open <= gap_extend < 0:
        raise ValueError("A abertura deve ser tão penalizante quanto a extensão ou mais, e ambas negativas.")
    if len(seq_a) < len(seq_b):
        seq_a, seq_b = seq_b, seq_a

    width = len(seq_b) + 1
    previous = [0] * width
    current = [0] * width
    if not local:
        for j in range(1, width):
            previous[j] = gap_open + (j - 1) * gap_extend
    # Estado vertical da linha anterior por coluna. O horizontal só precisa
    # da célula imediatamente à esquerda. Nenhum existe nas bordas de origem.
    vertical = [-inf] * width
    maximum = 0
    for i, token_a in enumerate(seq_a, start=1):
        current[0] = 0 if local else gap_open + (i - 1) * gap_extend
        horizontal = -inf
        for j, token_b in enumerate(seq_b, start=1):
            vertical[j] = max(previous[j] + gap_open, vertical[j] + gap_extend)
            horizontal = max(current[j - 1] + gap_open, horizontal + gap_extend)
            diagonal = previous[j - 1] + scoring.substitution_score(token_a, token_b)
            best = max(diagonal, vertical[j], horizontal)
            if local:
                best = max(0, best)
                maximum = max(maximum, best)
            current[j] = best
        previous, current = current, previous
    return int(maximum if local else previous[-1])


def experiment_rows() -> list[dict]:
    manifest = load_manifest()
    fixtures = verify_manifest_and_fixtures(manifest)
    settings = manifest["fixed_parameters"]
    scoring = ScoringConfig(**settings["scoring"])
    cases = []
    for pair in manifest["pairs"]:
        contents = [fixtures[pair[side]["fixture_id"]]["json_content"] for side in ("side_a", "side_b")]
        seq_a, seq_b = (
            import_sequence(side=side, fmt="json", content=content)
            for side, content in zip(("a", "b"), contents, strict=True)
        )
        for mode in settings["normalizations"]:
            tokens_a = tuple(item.token for item in normalize_sequence(seq_a, mode, side="a"))
            tokens_b = tuple(item.token for item in normalize_sequence(seq_b, mode, side="b"))
            cases.append((pair["pair_id"], mode, tokens_a, tokens_b, pair["length_comparable"]))

    base = ("PUSH", "MOV", "ADD", "SUB", "XOR", "CMP", "POP", "RET")
    contiguous = base[:4] + ("NOP",) * 4 + base[4:]
    dispersed = ("PUSH", "MOV", "NOP", "ADD", "SUB", "NOP", "XOR", "CMP", "NOP", "POP", "NOP", "RET")
    cases.extend((
        ("four_contiguous_insertions", "opcode", base, contiguous, True),
        ("four_dispersed_insertions", "opcode", base, dispersed, True),
    ))
    rows = []
    for name, mode, tokens_a, tokens_b, comparable in cases:
        for algorithm, align in ALGORITHMS.items():
            local = algorithm == "smith_waterman"
            reference = align(tokens_a, tokens_b, scoring).score
            rolling = SCORE_ALGORITHMS[algorithm](tokens_a, tokens_b, scoring)
            affine_as_linear = score_affine(
                tokens_a, tokens_b, scoring, gap_open=scoring.gap, gap_extend=scoring.gap, local=local,
            )
            if rolling != reference or affine_as_linear != reference:
                raise ValueError(f"Divergência de escore em {name}, {algorithm}, {mode}.")
            rows.append(dict(
                scenario=name, algorithm=algorithm, normalization=mode,
                n=len(tokens_a), m=len(tokens_b), length_comparable=comparable,
                match=scoring.match, mismatch=scoring.mismatch, linear_gap=scoring.gap,
                affine_open=GAP_OPEN, affine_extend=GAP_EXTEND,
                reference_score=reference, rolling_score=rolling, affine_as_linear=affine_as_linear,
                affine_score=score_affine(
                    tokens_a, tokens_b, scoring, gap_open=GAP_OPEN, gap_extend=GAP_EXTEND, local=local,
                ),
            ))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Arquivo CSV de resultados.")
    args = parser.parse_args()
    rows = experiment_rows()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_csv(args.output, rows)


if __name__ == "__main__":
    main()
