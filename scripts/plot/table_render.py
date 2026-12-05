#!/usr/bin/env python3
"""Shared table rendering utilities (terminal ASCII + matplotlib figure export)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Iterable, Sequence

# Ensure matplotlib has a writable config/cache directory before importing it.
if "MPLCONFIGDIR" not in os.environ:
    _cfg = Path.home() / ".config" / "matplotlib"
    if not (_cfg.exists() and os.access(_cfg, os.W_OK)):
        os.environ["MPLCONFIGDIR"] = str(Path(tempfile.gettempdir()) / "v2x-mplconfig")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle


# Palette (clean academic / publication style)
HEADER_BG = "#1E3A5F"
HEADER_FG = "#FFFFFF"
SECTION_BG = "#DCE6F2"
SECTION_FG = "#102A43"
ROW_EVEN = "#FFFFFF"
ROW_ODD = "#F7F9FC"
SUMMARY_BG = "#EDF7ED"
SUMMARY_FG = "#1B4332"
BEST_BG = "#E6F4EA"
BORDER_COLOR = "#CBD5E1"
TEXT_COLOR = "#1E293B"
SUBTITLE_COLOR = "#475569"


def format_terminal_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    section_indices: set[int] | None = None,
    summary_indices: set[int] | None = None,
    title: str = "",
) -> str:
    """Format a clean aligned text table for stdout."""
    section_indices = section_indices or set()
    summary_indices = summary_indices or set()
    ncols = len(headers)
    widths = [len(str(h)) for h in headers]

    for idx, row in enumerate(rows):
        if idx in section_indices:
            continue
        for c in range(min(ncols, len(row))):
            widths[c] = max(widths[c], len(str(row[c])))

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    eq_sep = "+=" + "=+=".join("=" * w for w in widths) + "=+"
    total_inner = len(sep) - 4

    lines: list[str] = []
    if title:
        lines.append(title)
    lines.append(sep)
    lines.append(
        "| "
        + " | ".join(str(headers[c]).ljust(widths[c]) for c in range(ncols))
        + " |"
    )
    lines.append(eq_sep)

    for idx, row in enumerate(rows):
        if idx in section_indices:
            label = str(row[0]).strip()
            lines.append(sep)
            lines.append(f"| {label.ljust(total_inner)} |")
            lines.append(sep)
            continue
        if idx in summary_indices:
            lines.append(sep)
        cells = []
        for c in range(ncols):
            val = str(row[c]) if c < len(row) else ""
            # Right-align numeric-looking columns (except first column)
            if c > 0 and _looks_numeric(val):
                cells.append(val.rjust(widths[c]))
            else:
                cells.append(val.ljust(widths[c]))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append(sep)
    return "\n".join(lines)


def _looks_numeric(val: str) -> bool:
    s = val.strip().rstrip("%").replace(",", "")
    if not s or s in {"-", "N/A", "n/a"}:
        return False
    try:
        float(s)
        return True
    except ValueError:
        return False


def _estimate_col_widths(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    section_indices: set[int],
    max_col_chars: Sequence[int] | None = None,
) -> list[float]:
    ncols = len(headers)
    char_lens = [max(len(str(h)), 4) for h in headers]
    for idx, row in enumerate(rows):
        if idx in section_indices:
            continue
        for c in range(min(ncols, len(row))):
            char_lens[c] = max(char_lens[c], len(str(row[c])))
    if max_col_chars:
        for c in range(min(ncols, len(max_col_chars))):
            if max_col_chars[c] > 0:
                char_lens[c] = min(char_lens[c], max_col_chars[c])
    # Convert character width to inches (approx 0.105 in/char + padding)
    return [max(0.75, n * 0.095 + 0.32) for n in char_lens]


def render_table_image(
    output_path: Path,
    title: str,
    subtitle: str,
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    *,
    section_indices: set[int] | None = None,
    summary_indices: set[int] | None = None,
    highlight_cells: set[tuple[int, int]] | None = None,
    col_align: Sequence[str] | None = None,
    max_col_chars: Sequence[int] | None = None,
    dpi: int = 200,
) -> Path:
    """Render a crisp publication-style table image (PNG, PDF, or SVG)."""
    section_indices = section_indices or set()
    summary_indices = summary_indices or set()
    highlight_cells = highlight_cells or set()

    ncols = len(headers)
    nrows = len(rows)
    col_widths_in = _estimate_col_widths(headers, rows, section_indices, max_col_chars)
    total_w_in = max(8.0, sum(col_widths_in) + 0.6)

    row_h_in = 0.28
    header_h_in = 0.38
    title_h_in = 0.72 if subtitle else 0.48
    margin_bottom_in = 0.25
    total_h_in = title_h_in + header_h_in + nrows * row_h_in + margin_bottom_in

    fig = plt.figure(figsize=(total_w_in, total_h_in), dpi=dpi, facecolor="white")
    ax = fig.add_axes([0.02, 0.01, 0.96, 0.98])
    ax.set_xlim(0, sum(col_widths_in))
    ax.set_ylim(0, total_h_in)
    ax.axis("off")

    table_w = sum(col_widths_in)
    x_edges = [0.0]
    for w in col_widths_in:
        x_edges.append(x_edges[-1] + w)

    # Title & subtitle
    y_cursor = total_h_in - 0.12
    ax.text(
        0.02,
        y_cursor,
        title,
        ha="left",
        va="top",
        fontsize=13,
        fontweight="bold",
        color=HEADER_BG,
        family="DejaVu Sans",
    )
    if subtitle:
        ax.text(
            0.02,
            y_cursor - 0.28,
            subtitle,
            ha="left",
            va="top",
            fontsize=8.5,
            color=SUBTITLE_COLOR,
            family="DejaVu Sans",
        )

    # Header bar
    y_top = total_h_in - title_h_in
    y_hdr_bot = y_top - header_h_in
    ax.add_patch(
        Rectangle(
            (0.0, y_hdr_bot),
            table_w,
            header_h_in,
            facecolor=HEADER_BG,
            edgecolor=HEADER_BG,
            linewidth=0.8,
        )
    )
    for c in range(ncols):
        align = col_align[c] if col_align and c < len(col_align) else ("left" if c == 0 else "right")
        tx = x_edges[c] + 0.10 if align == "left" else (
            (x_edges[c] + x_edges[c + 1]) / 2.0 if align == "center" else x_edges[c + 1] - 0.10
        )
        ax.text(
            tx,
            y_hdr_bot + header_h_in / 2.0,
            str(headers[c]),
            ha=align,
            va="center",
            fontsize=8.8,
            fontweight="bold",
            color=HEADER_FG,
            family="DejaVu Sans",
        )

    # Data rows
    y_row_top = y_hdr_bot
    stripe = 0
    for r_idx, row in enumerate(rows):
        y_row_bot = y_row_top - row_h_in

        if r_idx in section_indices:
            stripe = 0
            ax.add_patch(
                Rectangle(
                    (0.0, y_row_bot),
                    table_w,
                    row_h_in,
                    facecolor=SECTION_BG,
                    edgecolor=BORDER_COLOR,
                    linewidth=0.6,
                )
            )
            ax.text(
                0.10,
                y_row_bot + row_h_in / 2.0,
                str(row[0]),
                ha="left",
                va="center",
                fontsize=8.6,
                fontweight="bold",
                color=SECTION_FG,
                family="DejaVu Sans",
            )
            y_row_top = y_row_bot
            continue

        is_summary = r_idx in summary_indices
        base_bg = SUMMARY_BG if is_summary else (ROW_EVEN if stripe % 2 == 0 else ROW_ODD)
        stripe += 1

        ax.add_patch(
            Rectangle(
                (0.0, y_row_bot),
                table_w,
                row_h_in,
                facecolor=base_bg,
                edgecolor="none",
            )
        )

        for c in range(ncols):
            if (r_idx, c) in highlight_cells:
                ax.add_patch(
                    Rectangle(
                        (x_edges[c], y_row_bot),
                        col_widths_in[c],
                        row_h_in,
                        facecolor=BEST_BG,
                        edgecolor="none",
                    )
                )

            val = str(row[c]) if c < len(row) else ""
            if max_col_chars and c < len(max_col_chars) and max_col_chars[c] > 0 and len(val) > max_col_chars[c]:
                val = val[: max_col_chars[c] - 1] + "…"

            if col_align and c < len(col_align):
                align = col_align[c]
            else:
                align = "left" if c == 0 else ("right" if _looks_numeric(val) else "center")

            tx = x_edges[c] + 0.10 if align == "left" else (
                (x_edges[c] + x_edges[c + 1]) / 2.0 if align == "center" else x_edges[c + 1] - 0.10
            )
            fontweight = "bold" if (is_summary or (r_idx, c) in highlight_cells) else "normal"
            fg = SUMMARY_FG if is_summary else TEXT_COLOR
            ax.text(
                tx,
                y_row_bot + row_h_in / 2.0,
                val,
                ha=align,
                va="center",
                fontsize=8.0,
                fontweight=fontweight,
                color=fg,
                family="DejaVu Sans Mono" if (c > 0 and _looks_numeric(val)) else "DejaVu Sans",
            )

        # Horizontal row divider
        ax.plot(
            [0.0, table_w],
            [y_row_bot, y_row_bot],
            color=BORDER_COLOR,
            linewidth=0.8 if is_summary else 0.45,
        )
        y_row_top = y_row_bot

    # Outer border & subtle vertical column dividers
    ax.add_patch(
        Rectangle(
            (0.0, y_row_top),
            table_w,
            y_top - y_row_top,
            facecolor="none",
            edgecolor=HEADER_BG,
            linewidth=0.9,
        )
    )
    for x in x_edges[1:-1]:
        ax.plot([x, x], [y_row_top, y_hdr_bot], color=BORDER_COLOR, linewidth=0.35, alpha=0.7)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=dpi, bbox_inches="tight", facecolor="white", pad_inches=0.12)
    plt.close(fig)
    return output_path


def default_output_path(csv_path: Path, fmt: str = "png") -> Path:
    fmt = fmt.lstrip(".").lower()
    return csv_path.with_name(f"{csv_path.stem}-table.{fmt}")


def pretty_category(cat: str) -> str:
    mapping = {
        "metadata": "Metadata & Configuration",
        "reliability": "Reliability & Packet Delivery",
        "throughput": "Throughput & Signaling Overhead",
        "latency": "End-to-End Latency & Jitter",
        "handover": "Bootstrap & Handover Performance",
        "ctra": "CTRA Trajectory Prediction",
        "5g_nr": "5G NR Radio Layer (Simu5G)",
        "crypto_latency": "Security & Cryptographic Latencies",
        "v2v_impostor": "3-Vehicle V2V & Impostor Resistance",
    }
    return mapping.get(cat, cat.replace("_", " ").title())

