#!/usr/bin/env python3
"""Table plotter for multi-baseline comparison CSVs (*-comparison.csv)."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

from table_render import (
    default_output_path,
    format_terminal_table,
    pretty_category,
    render_table_image,
)

# Metrics where higher is better vs lower is better (for subtle best-cell highlighting)
HIGHER_IS_BETTER = {
    "ot_pdr_pct",
    "e2e_cloud_pdr_pct",
    "ta_acceptance_rate_pct",
    "ot_tx_goodput_kbps",
    "cloud_it_goodput_kbps",
    "handover_success_rate_pct",
    "ctra_prediction_accuracy_pct",
    "backhaul_signaling_reduction_pct",
    "v2v_pdr_pct",
}

LOWER_IS_BETTER = {
    "marshal_refused",
    "cloud_refused",
    "e2e_plr_pct",
    "control_bytes_sent",
    "protocol_control_overhead_pct",
    "backhaul_messages_delivered",
    "e2e_latency_mean_ms",
    "e2e_latency_p50_ms",
    "e2e_latency_p95_ms",
    "e2e_latency_max_ms",
    "jitter_mean_ms",
    "handover_latency_mean_ms",
    "handover_latency_max_ms",
    "handover_interruption_time_mean_ms",
    "handover_interruption_time_max_ms",
    "auth_latency_mean_ms",
    "group_key_latency_mean_ms",
    "v2v_latency_mean_ms",
    "impostor_bootstrap_granted",
    "impostor_handover_granted",
    "impostor_cloud_accepted",
    "impostor_v2v_accepted",
    "impostor_eavesdrop_decrypted",
}


def plot_comparison(csv_path: Path, output_path: Path | None = None, fmt: str = "png", quiet: bool = False) -> Path:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        if len(fieldnames) < 5 or fieldnames[:3] != ["category", "metric", "unit"]:
            raise ValueError(f"Not a comparison CSV: {csv_path}")
        run_cols = [c for c in fieldnames[3:] if c != "description"]
        raw_rows = list(reader)

    headers = ["Metric", "Unit"] + run_cols
    rows: list[list[str]] = []
    section_indices: set[int] = set()
    highlight_cells: set[tuple[int, int]] = set()

    current_cat = None
    for rec in raw_rows:
        cat = (rec.get("category") or "").strip()
        metric = (rec.get("metric") or "").strip()
        unit = (rec.get("unit") or "-").strip()
        if cat != current_cat:
            current_cat = cat
            section_indices.add(len(rows))
            rows.append([pretty_category(cat)] + [""] * (len(headers) - 1))

        vals = [(rec.get(c) or "").strip() for c in run_cols]
        r_idx = len(rows)
        rows.append([metric, unit] + vals)

        # Highlight best value across baselines when at least 2 distinct numeric values exist
        if len(run_cols) >= 2 and (metric in HIGHER_IS_BETTER or metric in LOWER_IS_BETTER):
            parsed: list[tuple[int, float]] = []
            for i, v in enumerate(vals):
                try:
                    parsed.append((i, float(v)))
                except ValueError:
                    pass
            if len(parsed) == len(run_cols):
                distinct = {v for _, v in parsed}
                if len(distinct) > 1:
                    target = max(distinct) if metric in HIGHER_IS_BETTER else min(distinct)
                    for i, v in parsed:
                        if v == target:
                            highlight_cells.add((r_idx, 2 + i))

    out = output_path or default_output_path(csv_path, fmt)
    title = f"Multi-Baseline Comparison — {csv_path.stem}"
    subtitle = f"Source: {csv_path.name}  |  Columns: {', '.join(run_cols)}  |  Green = best per metric"

    if not quiet:
        print(format_terminal_table(headers, rows, section_indices=section_indices, title=title))

    col_align = ["left", "center"] + ["right"] * len(run_cols)
    render_table_image(
        out,
        title,
        subtitle,
        headers,
        rows,
        section_indices=section_indices,
        highlight_cells=highlight_cells,
        col_align=col_align,
    )
    print(f"[plot_comparison] wrote {out}")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Render *-comparison.csv into a formatted table image.")
    parser.add_argument("csv_file", type=Path, help="Path to *-comparison.csv")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output image path (.png/.pdf/.svg)")
    parser.add_argument("--format", default="png", help="Output format when --out is omitted (default: png)")
    parser.add_argument("--quiet", action="store_true", help="Do not print ASCII table to stdout")
    args = parser.parse_args()
    plot_comparison(args.csv_file, args.out, args.format, args.quiet)


if __name__ == "__main__":
    main()

