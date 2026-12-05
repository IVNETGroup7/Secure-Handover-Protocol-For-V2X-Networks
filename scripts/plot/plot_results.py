#!/usr/bin/env python3
"""Generic dispatcher for plotting any V2X evaluation CSV into a formatted table.

Automatically detects the CSV schema from its header and invokes the corresponding
specialized helper script:
  - comparison (*-comparison.csv) -> plot_comparison.py
  - summary    (*-summary.csv)    -> plot_summary.py
  - handovers  (*-handovers.csv)  -> plot_handovers.py
  - packets    (*-packets.csv)    -> plot_packets.py
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
RESULTS_DIR = SCRIPT_DIR.parent.parent / "artery-sim" / "scenario" / "results"


def resolve_csv_path(raw: Path) -> Path:
    """Resolve a CSV filename (defaulting to artery-sim/scenario/results/) or an explicit path."""
    candidates = [
        RESULTS_DIR / raw,
        RESULTS_DIR / (raw.name if raw.suffix == ".csv" else f"{raw.name}.csv"),
        raw,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return RESULTS_DIR / raw


def detect_csv_kind(csv_path: Path) -> str:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        try:
            header = [col.strip() for col in next(reader)]
        except StopIteration:
            raise ValueError(f"CSV file is empty: {csv_path}")

    if header[:4] == ["category", "metric", "value", "unit"]:
        return "summary"
    if len(header) >= 5 and header[:3] == ["category", "metric", "unit"]:
        return "comparison"
    if "handover_id" in header and "from_rsu" in header:
        return "handovers"
    if "seq" in header and "e2e_latency_ms" in header:
        return "packets"

    raise ValueError(
        f"Unrecognized CSV schema in {csv_path} (header={header}). "
        "Supported types: *-comparison.csv, *-summary.csv, *-handovers.csv, *-packets.csv."
    )


HELPERS = {
    "comparison": SCRIPT_DIR / "plot_comparison.py",
    "summary": SCRIPT_DIR / "plot_summary.py",
    "handovers": SCRIPT_DIR / "plot_handovers.py",
    "packets": SCRIPT_DIR / "plot_packets.py",
}


def dispatch(csv_arg: Path, out: Path | None, fmt: str, quiet: bool) -> int:
    csv_path = resolve_csv_path(csv_arg)
    if not csv_path.is_file():
        print(
            f"error: CSV file not found: {csv_arg} (looked in {RESULTS_DIR})",
            file=sys.stderr,
        )
        return 2

    kind = detect_csv_kind(csv_path)
    helper = HELPERS[kind]
    cmd = [sys.executable, str(helper), str(csv_path), "--format", fmt]
    if out is not None:
        cmd.extend(["--out", str(out)])
    if quiet:
        cmd.append("--quiet")

    print(f"[plot] detected type '{kind}' -> running {helper.name}")
    return subprocess.call(cmd)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generic V2X CSV table plotter: auto-detects CSV type and calls the specific helper."
    )
    parser.add_argument(
        "csv_file",
        type=Path,
        help="CSV filename inside artery-sim/scenario/results/ (or explicit path)",
    )
    parser.add_argument("-o", "--out", type=Path, default=None, help="Optional output file path (.png, .pdf, .svg)")
    parser.add_argument("--format", default="png", help="Output format when --out is omitted (default: png)")
    parser.add_argument("--quiet", action="store_true", help="Suppress terminal ASCII table output")
    args = parser.parse_args()
    return dispatch(args.csv_file, args.out, args.format, args.quiet)


if __name__ == "__main__":
    raise SystemExit(main())

