#!/usr/bin/env python3
"""Table plotter for per-handover event CSVs (*-handovers.csv)."""

from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path

from table_render import default_output_path, format_terminal_table, render_table_image


def _stats(values: list[float]) -> tuple[float, float, float, float]:
    n = len(values)
    if n == 0:
        return (0.0, 0.0, 0.0, 0.0)
    mean = sum(values) / n
    var = sum((x - mean) ** 2 for x in values) / (n - 1) if n > 1 else 0.0
    return (mean, math.sqrt(var), min(values), max(values))


def _f(rec: dict[str, str], key: str) -> float | None:
    raw = (rec.get(key) or "").strip()
    if not raw or raw in {"-", "nan", "NaN"}:
        return None
    try:
        v = float(raw)
        return None if math.isnan(v) else v
    except ValueError:
        return None


def plot_handovers(csv_path: Path, output_path: Path | None = None, fmt: str = "png", quiet: bool = False) -> Path:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        if "handover_id" not in fieldnames or "from_rsu" not in fieldnames:
            raise ValueError(f"Not a handovers CSV: {csv_path}")
        raw_rows = list(reader)

    headers = [
        "ID",
        "Vehicle",
        "RSU Transition",
        "gNB X2",
        "CTRA Hit",
        "Req Time (s)",
        "Lead (ms)",
        "HO Delay (ms)",
        "HIT (ms)",
        "Dist (m)",
    ]
    rows: list[list[str]] = []
    summary_indices: set[int] = set()

    leads: list[float] = []
    delays: list[float] = []
    hits: list[float] = []
    dists: list[float] = []
    ctra_hits = 0

    for rec in raw_rows:
        hid = (rec.get("handover_id") or "").strip()
        veh = (rec.get("vehicle") or "").strip()
        rsu_tr = f"{(rec.get('from_rsu') or '').strip()} -> {(rec.get('to_rsu') or '').strip()}"
        from_g = (rec.get("nr_from_gnb") or "").strip()
        to_g = (rec.get("nr_to_gnb") or "").strip()
        gnb_tr = f"{from_g}->{to_g}" if (from_g and to_g and from_g != "0" and to_g != "0") else "-"
        ctra_acc = (rec.get("ctra_accurate") or "0").strip()
        ctra_str = "HIT" if ctra_acc == "1" else "-"
        if ctra_acc == "1":
            ctra_hits += 1

        req_t = _f(rec, "fwd_req_time_s")
        lead = _f(rec, "prefetch_lead_time_ms")
        delay = _f(rec, "handover_e2e_delay_ms")
        hit = _f(rec, "handover_interruption_time_ms")
        dist = _f(rec, "handover_dist_m")

        if lead is not None and lead >= 0:
            leads.append(lead)
        if delay is not None:
            delays.append(delay)
        if hit is not None and hit >= 0:
            hits.append(hit)
        if dist is not None:
            dists.append(dist)

        rows.append([
            hid,
            veh,
            rsu_tr,
            gnb_tr,
            ctra_str,
            f"{req_t:.3f}" if req_t is not None else "-",
            f"{lead:.1f}" if (lead is not None and lead >= 0) else "-",
            f"{delay:.2f}" if delay is not None else "-",
            f"{hit:.2f}" if (hit is not None and hit >= 0) else "-",
            f"{dist:.2f}" if dist is not None else "-",
        ])

    if raw_rows:
        l_mean, _, _, _ = _stats(leads)
        d_mean, d_std, d_min, d_max = _stats(delays)
        h_mean, h_std, h_min, h_max = _stats(hits)
        dist_mean, _, _, _ = _stats(dists)

        summary_indices.add(len(rows))
        rows.append([
            "Mean",
            f"n={len(raw_rows)}",
            "All RSUs",
            "-",
            f"{ctra_hits}/{len(raw_rows)}",
            "-",
            f"{l_mean:.1f}" if leads else "-",
            f"{d_mean:.2f}",
            f"{h_mean:.2f}" if hits else "-",
            f"{dist_mean:.2f}" if dists else "-",
        ])
        summary_indices.add(len(rows))
        rows.append([
            "Std / Range",
            "-",
            "min..max",
            "-",
            "-",
            "-",
            "-",
            f"±{d_std:.1f} [{d_min:.1f}..{d_max:.1f}]" if delays else "-",
            f"±{h_std:.1f} [{h_min:.1f}..{h_max:.1f}]" if hits else "-",
            "-",
        ])

    out = output_path or default_output_path(csv_path, fmt)
    title = f"Handover Events — {csv_path.stem}"
    subtitle = f"Source: {csv_path.name}  |  Total handovers: {len(raw_rows)}"

    if not quiet:
        print(format_terminal_table(headers, rows, summary_indices=summary_indices, title=title))

    render_table_image(
        out,
        title,
        subtitle,
        headers,
        rows,
        summary_indices=summary_indices,
        col_align=["center", "left", "center", "center", "center", "right", "right", "right", "right", "right"],
    )
    print(f"[plot_handovers] wrote {out}")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Render *-handovers.csv into a formatted table image.")
    parser.add_argument("csv_file", type=Path, help="Path to *-handovers.csv")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output image path (.png/.pdf/.svg)")
    parser.add_argument("--format", default="png", help="Output format when --out is omitted (default: png)")
    parser.add_argument("--quiet", action="store_true", help="Do not print ASCII table to stdout")
    args = parser.parse_args()
    plot_handovers(args.csv_file, args.out, args.format, args.quiet)


if __name__ == "__main__":
    main()

