#!/usr/bin/env python3
"""Table plotter for single-run summary CSVs (*-summary.csv)."""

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


def plot_summary(csv_path: Path, output_path: Path | None = None, fmt: str = "png", quiet: bool = False) -> Path:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        if fieldnames[:4] != ["category", "metric", "value", "unit"]:
            raise ValueError(f"Not a summary CSV: {csv_path}")
        raw_rows = list(reader)

    headers = ["Metric", "Value", "Unit", "Description"]
    rows: list[list[str]] = []
    section_indices: set[int] = set()
    meta: dict[str, str] = {}

    current_cat = None
    for rec in raw_rows:
        cat = (rec.get("category") or "").strip()
        metric = (rec.get("metric") or "").strip()
        value = (rec.get("value") or "").strip()
        unit = (rec.get("unit") or "-").strip()
        desc = (rec.get("description") or "").strip()

        if cat == "metadata":
            meta[metric] = value

        if cat != current_cat:
            current_cat = cat
            section_indices.add(len(rows))
            rows.append([pretty_category(cat), "", "", ""])

        rows.append([metric, value, unit, desc])

    out = output_path or default_output_path(csv_path, fmt)
    cfg = meta.get("config_name", csv_path.stem)
    mode = meta.get("mode", "")
    otp = meta.get("otp_algorithm", "")
    title = f"Evaluation Summary — {cfg}"
    subtitle_parts = [f"Source: {csv_path.name}"]
    if mode:
        subtitle_parts.append(f"Backend: {mode}")
    if otp:
        subtitle_parts.append(f"OTP: {otp}")
    subtitle = "  |  ".join(subtitle_parts)

    if not quiet:
        print(format_terminal_table(headers, rows, section_indices=section_indices, title=title))

    render_table_image(
        out,
        title,
        subtitle,
        headers,
        rows,
        section_indices=section_indices,
        col_align=["left", "right", "center", "left"],
        max_col_chars=[36, 28, 10, 68],
    )
    print(f"[plot_summary] wrote {out}")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Render *-summary.csv into a formatted table image.")
    parser.add_argument("csv_file", type=Path, help="Path to *-summary.csv")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output image path (.png/.pdf/.svg)")
    parser.add_argument("--format", default="png", help="Output format when --out is omitted (default: png)")
    parser.add_argument("--quiet", action="store_true", help="Do not print ASCII table to stdout")
    args = parser.parse_args()
    plot_summary(args.csv_file, args.out, args.format, args.quiet)


if __name__ == "__main__":
    main()

