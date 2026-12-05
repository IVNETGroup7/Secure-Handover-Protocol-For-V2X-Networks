#!/usr/bin/env python3
"""Table plotter for per-packet trace CSVs (*-packets.csv), aggregated by vehicle and RSU."""

from __future__ import annotations

import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path

from table_render import default_output_path, format_terminal_table, render_table_image


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(math.floor(k))
    hi = int(math.ceil(k))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def _summarize_group(label: str, recs: list[dict[str, float]]) -> list[str]:
    n = len(recs)
    if n == 0:
        return [label, "0", "-", "-", "-", "-", "-", "-", "-", "-"]
    e2e = sorted(r["e2e"] for r in recs)
    ul = [r["ul"] for r in recs]
    ta = [r["ta"] for r in recs]
    jit = [r["jit"] for r in recs]
    ot_b = sum(r["ot_b"] for r in recs)

    e2e_mean = sum(e2e) / n
    e2e_std = math.sqrt(sum((x - e2e_mean) ** 2 for x in e2e) / (n - 1)) if n > 1 else 0.0
    ul_mean = sum(ul) / n
    ta_mean = sum(ta) / n
    jit_mean = sum(jit) / n

    return [
        label,
        str(n),
        f"{ul_mean:.2f}",
        f"{ta_mean:.2f}",
        f"{e2e_mean:.2f}",
        f"{e2e_std:.2f}",
        f"{_percentile(e2e, 50):.2f}",
        f"{_percentile(e2e, 95):.2f}",
        f"{e2e[-1]:.2f}",
        f"{jit_mean:.2f} ({int(ot_b / 1024)} KB)",
    ]


def plot_packets(csv_path: Path, output_path: Path | None = None, fmt: str = "png", quiet: bool = False) -> Path:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        if "seq" not in fieldnames or "e2e_latency_ms" not in fieldnames:
            raise ValueError(f"Not a packets CSV: {csv_path}")

        all_recs: list[dict[str, float]] = []
        by_vehicle: dict[str, list[dict[str, float]]] = defaultdict(list)
        by_rsu: dict[str, list[dict[str, float]]] = defaultdict(list)
        by_pair: dict[tuple[str, str], list[dict[str, float]]] = defaultdict(list)

        for row in reader:
            rec = {
                "ul": float(row["nr_uplink_ms"]),
                "ta": float(row["rsu_ta_ms"]),
                "e2e": float(row["e2e_latency_ms"]),
                "jit": float(row["jitter_ms"]),
                "ot_b": float(row["ot_bytes"]),
            }
            veh = (row.get("vehicle") or "node[0]").strip()
            rsu = (row.get("rsu") or "rsu[0]").strip()
            all_recs.append(rec)
            by_vehicle[veh].append(rec)
            by_rsu[rsu].append(rec)
            by_pair[(veh, rsu)].append(rec)

    headers = [
        "Slice",
        "Packets",
        "NR UL Mean (ms)",
        "RSU TA Mean (ms)",
        "E2E Mean (ms)",
        "E2E Std (ms)",
        "E2E p50 (ms)",
        "E2E p95 (ms)",
        "E2E Max (ms)",
        "Jitter Mean ms (OT Vol)",
    ]
    rows: list[list[str]] = []
    section_indices: set[int] = set()
    summary_indices: set[int] = set()

    section_indices.add(len(rows))
    rows.append(["By Vehicle"] + [""] * (len(headers) - 1))
    for veh in sorted(by_vehicle):
        rows.append(_summarize_group(veh, by_vehicle[veh]))

    section_indices.add(len(rows))
    rows.append(["By RSU"] + [""] * (len(headers) - 1))
    for rsu in sorted(by_rsu):
        rows.append(_summarize_group(rsu, by_rsu[rsu]))

    section_indices.add(len(rows))
    rows.append(["By Vehicle x RSU"] + [""] * (len(headers) - 1))
    for veh, rsu in sorted(by_pair):
        rows.append(_summarize_group(f"{veh} -> {rsu}", by_pair[(veh, rsu)]))

    summary_indices.add(len(rows))
    rows.append(_summarize_group("ALL PACKETS", all_recs))

    out = output_path or default_output_path(csv_path, fmt)
    title = f"Packet Latency & Jitter Summary — {csv_path.stem}"
    subtitle = f"Source: {csv_path.name}  |  Total delivered packets: {len(all_recs)}"

    if not quiet:
        print(
            format_terminal_table(
                headers,
                rows,
                section_indices=section_indices,
                summary_indices=summary_indices,
                title=title,
            )
        )

    render_table_image(
        out,
        title,
        subtitle,
        headers,
        rows,
        section_indices=section_indices,
        summary_indices=summary_indices,
        col_align=["left"] + ["right"] * (len(headers) - 1),
    )
    print(f"[plot_packets] wrote {out}")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Render *-packets.csv into a formatted summary table image.")
    parser.add_argument("csv_file", type=Path, help="Path to *-packets.csv")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output image path (.png/.pdf/.svg)")
    parser.add_argument("--format", default="png", help="Output format when --out is omitted (default: png)")
    parser.add_argument("--quiet", action="store_true", help="Do not print ASCII table to stdout")
    args = parser.parse_args()
    plot_packets(args.csv_file, args.out, args.format, args.quiet)


if __name__ == "__main__":
    main()

