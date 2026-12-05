"""Benchmark reproduzível do núcleo de alinhamento e da cota do serviço."""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from random import Random
from statistics import median
from time import perf_counter_ns

from backend.algorithms import DEFAULT_SCORING, ScoringConfig, align_global, align_local
from benchmarks._resident import METHODS, peak_rss_bytes

ROOT = Path(__file__).resolve().parents[1]
DEMO_FIXTURE = Path("backend/tests/fixtures/ta01-align.json")
SEED = 202608
TOKENS = ("MOV", "ADD", "SUB", "XOR", "CMP", "NOP", "PUSH", "RET")
ALGORITHMS = {"needleman_wunsch": align_global, "smith_waterman": align_local}


@dataclass(frozen=True)
class Scenario:
    name: str
    n: int
    m: int
    source: str = "seeded"
    scoring: ScoringConfig = DEFAULT_SCORING

    @property
    def cells(self) -> int:
        return (self.n + 1) * (self.m + 1)


SCENARIOS = (
    Scenario("demo_nop", 6, 7, "fixture"),
    Scenario("square_64", 64, 64),
    Scenario("square_256", 256, 256),
    Scenario("square_limit", 499, 499),
    Scenario("asymmetric_16_256", 16, 256),
    Scenario("asymmetric_64_1000", 64, 1000),
    Scenario("just_below_limit", 498, 500),
    Scenario("asymmetric_limit_tall", 1999, 124),
    Scenario("asymmetric_limit_wide", 124, 1999),
    Scenario("empty_a", 0, 2000),
    Scenario("empty_b", 2000, 0),
    Scenario("both_empty", 0, 0),
    Scenario("identical_high_scores", 499, 499, "identical", ScoringConfig(100, -100, -100)),
)

# Séries de crescimento automatizadas (TA-16). "p0" é a rodada de referência da TA-08.
SERIES: dict[str, tuple[Scenario, ...]] = {
    "p0": SCENARIOS,
    "square": tuple(Scenario(f"series_square_{n}", n, n) for n in (32, 64, 128, 256, 384, 499)),
    "rectangular": tuple(
        Scenario(f"series_rectangular_16x{m}", 16, m) for m in (128, 256, 512, 1024, 2000)
    ),
}


def scenarios_by_name() -> dict[str, Scenario]:
    return {scenario.name: scenario for scenarios in SERIES.values() for scenario in scenarios}


BOUNDARY_DIMENSIONS = (
    (498, 500),
    (499, 499),
    (1999, 124),
    (124, 1999),
    (128, 1937),
    (500, 499),
    (2000, 124),
    (124, 2000),
)


def tokens_for(scenario: Scenario) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if scenario.source == "fixture":
        fixtures = json.loads((ROOT / DEMO_FIXTURE).read_text(encoding="utf-8"))
        response = next(
            fixture["expected_response"]
            for fixture in fixtures
            if fixture["case"] == "global_with_insertion"
        )
        return (
            tuple(item["token"] for item in response["inputs"]["a"]["instructions"]),
            tuple(item["token"] for item in response["inputs"]["b"]["instructions"]),
        )
    if scenario.source == "identical":
        return ("NOP",) * scenario.n, ("NOP",) * scenario.m

    rng = Random(SEED)
    return (
        tuple(rng.choice(TOKENS) for _ in range(scenario.n)),
        tuple(rng.choice(TOKENS) for _ in range(scenario.m)),
    )


def measure(scenario: Scenario, algorithm: str, mode: str, warmups: int, repeats: int) -> dict:
    seq_a, seq_b = tokens_for(scenario)
    if (len(seq_a), len(seq_b)) != (scenario.n, scenario.m):
        raise ValueError(f"Dimensões inesperadas na entrada de {scenario.name}.")

    align = ALGORITHMS[algorithm]
    if mode == "time":
        times = []
        for _ in range(warmups + repeats):
            start = perf_counter_ns()
            result = align(seq_a, seq_b, scenario.scoring)
            duration = perf_counter_ns() - start
            times.append(duration)
            cells = result.cells_allocated
            score = result.score
            del result
        measurements = {"warmup_ns": times[:warmups], "elapsed_ns": times[warmups:]}
    else:
        baseline = peak_rss_bytes()
        result = align(seq_a, seq_b, scenario.scoring)
        measurements = {"baseline_peak_rss_bytes": baseline, "peak_rss_bytes": peak_rss_bytes()}
        cells = result.cells_allocated
        score = result.score

    if cells != scenario.cells:
        raise ValueError(f"O núcleo declarou {cells} células para {scenario.name}.")
    return {"score": score, **measurements}


def measure_in_subprocess(
    scenario: Scenario, algorithm: str, mode: str, warmups: int, repeats: int
) -> dict:
    process = subprocess.run(
        [
            sys.executable, "-m", "benchmarks.run_alignment",
            "--worker", mode, scenario.name, algorithm,
            "--warmups", str(warmups), "--repeats", str(repeats),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    return json.loads(process.stdout)


def verify_boundaries(cell_limit: int) -> list[dict]:
    from backend.analysis import ThreatAlignError, compare_sequences

    rows = []
    for algorithm in ALGORITHMS:
        for n, m in BOUNDARY_DIMENSIONS:
            requested = (n + 1) * (m + 1)
            row = dict(algorithm=algorithm, n=n, m=m, requested_cells=requested, limit=cell_limit)
            try:
                response = compare_sequences({
                    "a": {"format": "json", "content": ["NOP"] * n},
                    "b": {"format": "json", "content": ["NOP"] * m},
                    "algorithm": algorithm,
                    "normalization": "opcode",
                })
            except ThreatAlignError as error:
                expected = {"requested": requested, "limit": cell_limit, "n": n, "m": m}
                if requested <= cell_limit or error.code != "cell_limit_exceeded" or error.details != expected:
                    raise
                row.update(outcome="rejected", http_status=error.http_status, error_code=error.code)
            else:
                allocated = response["algorithm_stats"]["cells_allocated"]
                if requested > cell_limit or allocated != requested:
                    raise ValueError(f"Cota ou contagem de células inesperada: {row}.")
                row.update(outcome="accepted", http_status=200, cells_allocated=allocated)
            rows.append(row)
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    fields = dict.fromkeys(field for row in rows for field in row)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(fields), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def host_metadata() -> dict:
    host = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "logical_cpus": os.cpu_count(),
    }
    if sys.platform == "win32":
        inventory = subprocess.check_output(
            [
                "powershell.exe", "-NoProfile", "-Command",
                "$osInfo = Get-CimInstance Win32_OperatingSystem; "
                "$cpuInfo = Get-CimInstance Win32_Processor; "
                "@{ edition=$osInfo.Caption; version=$osInfo.Version; "
                "visible_ram_kib=[int64]$osInfo.TotalVisibleMemorySize; "
                "cpu_model=$cpuInfo.Name.Trim(); physical_cores=$cpuInfo.NumberOfCores } "
                "| ConvertTo-Json -Compress",
            ],
            text=True,
        )
        host.update(json.loads(inventory))
    elif sys.platform == "linux":
        cpu_info = Path("/proc/cpuinfo").read_text(encoding="utf-8")
        host["cpu_model"] = next(
            (line.split(":", 1)[1].strip() for line in cpu_info.splitlines() if line.startswith("model name")),
            platform.processor(),
        )
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
        host["visible_ram_kib"] = int(meminfo.splitlines()[0].split()[1])
    return host


def git_output(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).rstrip()


def run(args: argparse.Namespace, series: str, output: Path) -> None:
    from backend.analysis import DEFAULT_MAX_CELLS

    metadata = {
        "commit": git_output("rev-parse", "HEAD"),
        "git_status_at_start": git_output("status", "--porcelain"),
        "command": ["python", "-m", "benchmarks.run_alignment", *sys.argv[1:]],
        "conditions": args.conditions,
        "host": host_metadata(),
        "python": sys.version,
        "python_implementation": platform.python_implementation(),
        "time_method": "perf_counter_ns",
        "resident_memory_method": METHODS[sys.platform],
        "warmups": args.warmups,
        "time_repetitions": args.repeats,
        "resident_repetitions": 1,
        "random_seed": SEED,
        "random_tokens": TOKENS,
        "demo_fixture": DEMO_FIXTURE.as_posix(),
        "cell_limit": DEFAULT_MAX_CELLS,
        "series": series,
        "scenarios": [asdict(scenario) for scenario in SERIES[series]],
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    samples = []
    summaries = []
    for scenario in SERIES[series]:
        for algorithm in ALGORITHMS:
            timing = measure_in_subprocess(scenario, algorithm, "time", args.warmups, args.repeats)
            resident = measure_in_subprocess(scenario, algorithm, "resident", args.warmups, args.repeats)
            case = dict(
                scenario=scenario.name, algorithm=algorithm, n=scenario.n, m=scenario.m,
                cells_allocated=scenario.cells, score=timing["score"],
            )
            if resident.pop("score") != timing["score"]:
                raise ValueError(f"Resultado divergente entre as rodadas: {case}.")
            for phase, times in (("warmup", timing["warmup_ns"]), ("time", timing["elapsed_ns"])):
                samples.extend(
                    dict(case, phase=phase, repetition=i, elapsed_ns=duration)
                    for i, duration in enumerate(times, start=1)
                )
            samples.append(dict(case, phase="resident", repetition=1, **resident))
            measured = timing["elapsed_ns"]
            summaries.append(dict(
                case, repetitions=len(measured), median_ns=median(measured),
                min_ns=min(measured), max_ns=max(measured), **resident,
            ))

    boundaries = verify_boundaries(DEFAULT_MAX_CELLS)
    metadata["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / "samples.csv", samples)
    write_csv(output / "summary.csv", summaries)
    write_csv(output / "boundaries.csv", boundaries)
    (output / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"Série {series} concluída. Resultados em {output}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Diretório de saída dos resultados.")
    parser.add_argument("--warmups", type=int, default=1, help="Aquecimentos por caso (mínimo 1).")
    parser.add_argument("--repeats", type=int, default=5, help="Tempos por caso (mínimo 5).")
    parser.add_argument("--conditions", default="", help="Condições observadas durante a coleta.")
    parser.add_argument(
        "--series",
        action="append",
        choices=(*SERIES, "all"),
        help="Série a coletar, repetível. 'all' coleta todas; o padrão é 'p0'.",
    )
    parser.add_argument("--worker", nargs=3, metavar=("MODE", "SCENARIO", "ALGORITHM"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.warmups < 1 or args.repeats < 5:
        parser.error("Use ao menos um aquecimento e cinco repetições.")
    if args.worker:
        mode, name, algorithm = args.worker
        if mode not in ("time", "resident"):
            parser.error("Modo de medição inválido.")
        scenario = scenarios_by_name()[name]
        print(json.dumps(measure(scenario, algorithm, mode, args.warmups, args.repeats)))
        return
    if not args.output:
        parser.error("Informe --output.")
    if sys.platform not in METHODS:
        parser.error("O benchmark de memória requer Windows ou Linux.")
    requested = args.series or ["p0"]
    names = list(SERIES) if "all" in requested else list(dict.fromkeys(requested))
    for name in names:
        # Com uma única série, os arquivos ficam em --output, como na TA-08.
        run(args, name, args.output / name if len(names) > 1 else args.output)


if __name__ == "__main__":
    main()
