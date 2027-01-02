#!/usr/bin/env python3
"""Executive IBM Carbon / Cognos analytical SVG & @2x PNG chart generator for turtles benchmarks.

Reads benchmarks/results/summary.json and generates dual-theme (light + dark)
SVG charts suitable for GitHub README <picture> tags plus crisp @2x high-DPI PNGs
via rsvg-convert:

  1. hero-cold-warm-{light,dark}.{svg,png}
     Grouped horizontal comparison bars for turtles 0.5.5 (cold + warm) vs
     cargo-mutants 27.1.0 with aligned tabular metric and speedup columns.
  2. v055-vs-v053-{light,dark}.{svg,png}
     Release-over-release delta chart comparing turtles 0.5.5 against turtles
     0.5.3 across all 7 workloads (cold/warm wall time, outcomes.jsonl v4
     compression, and non_default_return unviable reduction).
  3. in-diff-pr-{light,dark}.{svg,png}
     Pull-request diff mode (--in-diff) turnaround on real upstream commits with
     aligned measured time and speedup columns.

Design system: IBM Carbon v11 / Cognos analytical palette (no gradients, no neon
glow, no rounded pills; hairline gridlines, tabular numerals, fixed columns).
Zero external Python dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import html
import json
import math
import shutil
import subprocess
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SUMMARY = ROOT_DIR / "benchmarks" / "results" / "summary.json"
DEFAULT_OUT_DIR = ROOT_DIR / "assets" / "charts"

FONT_SANS = "'IBM Plex Sans', 'Noto Sans', 'Liberation Sans', sans-serif"
FONT_MONO = "'IBM Plex Mono', 'Liberation Mono', 'JetBrainsMono NF', monospace"


THEMES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#ffffff",
        "surface": "#f4f4f4",
        "surface_alt": "#f9f9f9",
        "border": "#e0e0e0",
        "divider": "#c6c6c6",
        "grid": "#e0e0e0",
        "accent_rule": "#0f62fe",
        "text_primary": "#161616",
        "text_secondary": "#525252",
        "text_muted": "#6f6f6f",
        "turtles_cold": "#0f62fe",
        "turtles_warm": "#007d79",
        "v053_cold": "#a8a8a8",
        "v053_warm": "#6f6f6f",
        "cm_nextest": "#697077",
        "cm_default": "#c6c6c6",
        "cm_default_stroke": "#8d8d8d",
        "tag_cold_bg": "#edf5ff",
        "tag_cold_border": "#a6c8ff",
        "tag_cold_text": "#0043ce",
        "tag_warm_bg": "#d9fbfb",
        "tag_warm_border": "#3ddbd9",
        "tag_warm_text": "#005d5d",
        "tag_purple_bg": "#f6f2ff",
        "tag_purple_border": "#d4bbff",
        "tag_purple_text": "#491d8b",
        "compile_color": "#6929c4",
        "baseline_color": "#878d96",
        "exec_color": "#007d79",
    },
    "dark": {
        "bg": "#161616",
        "surface": "#262626",
        "surface_alt": "#1e1e1e",
        "border": "#393939",
        "divider": "#525252",
        "grid": "#2e2e2e",
        "accent_rule": "#4589ff",
        "text_primary": "#f4f4f4",
        "text_secondary": "#c6c6c6",
        "text_muted": "#8d8d8d",
        "turtles_cold": "#4589ff",
        "turtles_warm": "#08bdba",
        "v053_cold": "#525252",
        "v053_warm": "#6f6f6f",
        "cm_nextest": "#6f6f6f",
        "cm_default": "#4c4c4c",
        "cm_default_stroke": "#6f6f6f",
        "tag_cold_bg": "#1c2d4a",
        "tag_cold_border": "#335c9c",
        "tag_cold_text": "#a6c8ff",
        "tag_warm_bg": "#113333",
        "tag_warm_border": "#007d79",
        "tag_warm_text": "#9ef0f0",
        "tag_purple_bg": "#2c1d45",
        "tag_purple_border": "#6929c4",
        "tag_purple_text": "#d4bbff",
        "compile_color": "#a56eff",
        "baseline_color": "#878d96",
        "exec_color": "#08bdba",
    },
}


def esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def fmt_sec(val: float) -> str:
    if val < 1.0:
        return f"{val:.3f}s" if val < 0.2 else f"{val:.2f}s"
    if val < 10.0:
        return f"{val:.2f}s"
    if val < 120.0:
        return f"{val:.1f}s"
    mins = int(val // 60)
    secs = int(round(val - mins * 60))
    if secs == 60:
        mins += 1
        secs = 0
    return f"{mins}m{secs:02d}s"


def fmt_rate(val: float | None) -> str:
    if val is None:
        return ""
    if val < 0.01:
        return f"{val * 1000:.1f}ms/m"
    return f"{val:.2f}s/m"


def fmt_speedup(val: float) -> str:
    if val >= 1000.0:
        return f"{val / 1000.0:.1f}kx"
    if val >= 100.0:
        return f"{val:.0f}x"
    return f"{val:.1f}x"


def nice_max(raw_max: float) -> tuple[float, list[float]]:
    if raw_max <= 0:
        return 10.0, [0.0, 2.5, 5.0, 7.5, 10.0]
    exp = math.floor(math.log10(raw_max))
    base = 10 ** exp
    for mult in (1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0):
        top = mult * base
        if top >= raw_max * 1.05:
            step = top / 4.0
            return top, [step * i for i in range(5)]
    top = 10.0 * base
    step = top / 4.0
    return top, [step * i for i in range(5)]


def footer_text(env: dict[str, Any], extra: str = "", vs_cm: bool = True) -> str:
    cpu = env.get("cpu_model", "Linux x86_64").replace(" Processor", "").strip()
    jobs = env.get("jobs", 8)
    t_ver = env.get("turtles", "turtles 0.5.5")
    cm_ver = env.get("cargo_mutants", "cargo-mutants 27.1.0")
    cmp_label = f"{t_ver} vs {cm_ver}" if vs_cm else f"{t_ver} vs turtles 0.5.3 (rustc 1.100.0)"
    parts = [cpu, f"-j {jobs}", cmp_label, "Lower is better"]
    if extra:
        parts.append(extra)
    return "  |  ".join(parts)


def svg_frame(width: int, height: int, theme: dict[str, str], kicker: str, title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img">',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" '
        f'fill="{theme["bg"]}" stroke="{theme["border"]}" stroke-width="1"/>',
        f'<rect x="0" y="0" width="{width}" height="3" fill="{theme["accent_rule"]}"/>',
        f'<text x="32" y="28" font-family="{FONT_MONO}" font-size="10" font-weight="600" '
        f'letter-spacing="1.1" fill="{theme["text_muted"]}">{esc(kicker)}</text>',
        f'<text x="32" y="52" font-family="{FONT_SANS}" font-size="19" font-weight="600" '
        f'fill="{theme["text_primary"]}">{esc(title)}</text>',
        f'<text x="32" y="72" font-family="{FONT_SANS}" font-size="12" '
        f'fill="{theme["text_secondary"]}">{esc(subtitle)}</text>',
    ]


def metric_tag(
    right_x: float,
    y: float,
    text: str,
    bg: str,
    border: str,
    fg: str,
    h: float = 18.0,
) -> str:
    pad_x = 8
    w = max(78, int(len(text) * 6.5 + pad_x * 2))
    x = right_x - w
    return (
        f'<g transform="translate({x:.1f},{y:.1f})">'
        f'<rect x="0" y="0" width="{w}" height="{h:.1f}" rx="2" fill="{bg}" stroke="{border}" stroke-width="1"/>'
        f'<text x="{w / 2:.1f}" y="{h - 5.2:.1f}" text-anchor="middle" font-family="{FONT_MONO}" '
        f'font-size="10.2" font-weight="600" fill="{fg}">{esc(text)}</text>'
        "</g>"
    )


def render_hero_cold_warm(summary: dict[str, Any], mode: str) -> str:
    theme = THEMES[mode]
    env = summary.get("environment", {})
    targets = [t for t in summary.get("targets", []) if t.get("results")]

    width = 1080
    left_x = 32
    chart_x = 212
    chart_w = 340
    val_x = 572
    speedup_right_x = width - 32
    bar_h = 18
    bar_gap = 6
    group_pad_v = 11
    group_gap = 12

    series_defs = [
        ("cargo_mutants_default", "cargo-mutants (cargo test)", theme["cm_default"], theme["cm_default_stroke"]),
        ("cargo_mutants_nextest", "cargo-mutants (nextest)", theme["cm_nextest"], "none"),
        ("turtles_cold", "turtles 0.5.5 (cold, single-build)", theme["turtles_cold"], "none"),
        ("turtles_warm", "turtles 0.5.5 (warm v8 cache)", theme["turtles_warm"], "none"),
    ]

    active_per_target = []
    for t in targets:
        res = t["results"]
        present = [s for s in series_defs if s[0] in res]
        active_per_target.append((t, present))

    legend_y = 98
    col_hdr_y = 126
    body_top = 136
    footer_h = 54
    body_h = 0
    for _t, present in active_per_target:
        inner_h = len(present) * bar_h + max(0, len(present) - 1) * bar_gap
        body_h += inner_h + group_pad_v * 2 + group_gap
    height = body_top + body_h + footer_h

    lines = svg_frame(
        width,
        height,
        theme,
        kicker="BENCHMARK ANALYSIS  /  WALL-CLOCK PERFORMANCE (v0.5.5)",
        title="Mutation Testing Wall-Clock Time Across Six Public Rust Crates",
        subtitle="Bars scaled per crate vs slowest baseline. Direct readings report wall time, viable mutants, and rate.",
    )

    lx = float(left_x)
    for _key, label, fill, stroke in series_defs:
        stroke_attr = f' stroke="{stroke}" stroke-width="1"' if stroke != "none" else ""
        lines.append(
            f'<rect x="{lx:.1f}" y="{legend_y - 9:.1f}" width="10" height="10" rx="1" fill="{fill}"{stroke_attr}/>'
        )
        lines.append(
            f'<text x="{lx + 16:.1f}" y="{legend_y:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.4 + 32

    lines.append(f'<line x1="32" y1="112" x2="{width - 32}" y2="112" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="{left_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">CRATE</text>'
    )
    lines.append(
        f'<text x="{chart_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">RELATIVE DURATION (0% - 100%)</text>'
    )
    lines.append(
        f'<text x="{val_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WALL TIME  /  MUTANTS  /  RATE</text>'
    )
    lines.append(
        f'<text x="{speedup_right_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">SPEEDUP VS FASTEST BASELINE</text>'
    )
    lines.append(f'<line x1="32" y1="{body_top}" x2="{width - 32}" y2="{body_top}" stroke="{theme["divider"]}" stroke-width="1"/>')

    grid_bottom = height - footer_h - 4
    for pct in (0, 25, 50, 75, 100):
        gx = chart_x + (pct / 100.0) * chart_w
        stroke_c = theme["divider"] if pct == 0 else theme["grid"]
        lines.append(
            f'<line x1="{gx:.1f}" y1="{body_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{stroke_c}" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10" fill="{theme["text_muted"]}">{pct}%</text>'
        )

    cur_y = float(body_top + 6)
    for g_idx, (t, present) in enumerate(active_per_target):
        res = t["results"]
        local_max = max(float(res[key]["wall_s"]) for key, _, _, _ in present)
        if local_max <= 0:
            local_max = 1.0

        inner_h = len(present) * bar_h + max(0, len(present) - 1) * bar_gap
        band_h = inner_h + group_pad_v * 2
        if g_idx % 2 == 1:
            lines.append(
                f'<rect x="32" y="{cur_y:.1f}" width="{width - 64}" height="{band_h:.1f}" '
                f'fill="{theme["surface"]}" opacity="0.55"/>'
            )
            for pct in (0, 25, 50, 75, 100):
                gx = chart_x + (pct / 100.0) * chart_w
                stroke_c = theme["divider"] if pct == 0 else theme["grid"]
                lines.append(
                    f'<line x1="{gx:.1f}" y1="{cur_y:.1f}" x2="{gx:.1f}" y2="{cur_y + band_h:.1f}" '
                    f'stroke="{stroke_c}" stroke-width="1"/>'
                )

        content_top = cur_y + group_pad_v
        mid_y = content_top + inner_h / 2.0

        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y - 8:.1f}" font-family="{FONT_SANS}" font-size="13.5" font-weight="600" '
            f'fill="{theme["text_primary"]}">{esc(t["label"])}</text>'
        )
        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y + 8:.1f}" font-family="{FONT_SANS}" font-size="11" '
            f'fill="{theme["text_secondary"]}">{esc(t["tier"])}</text>'
        )
        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y + 23:.1f}" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["text_muted"]}">@{esc(t["commit"][:7])}</text>'
        )

        cm_candidates = [res[k] for k in ("cargo_mutants_default", "cargo_mutants_nextest") if k in res]
        ref_cm = min(cm_candidates, key=lambda item: float(item["wall_s"])) if cm_candidates else None

        for idx, (key, _label, fill, stroke) in enumerate(present):
            item = res[key]
            wall_s = float(item["wall_s"])
            viable = int(item["counts"]["viable"])
            rate = fmt_rate(item.get("sec_per_viable_mutant"))
            by = content_top + idx * (bar_h + bar_gap)
            bw = max(3.0, (wall_s / local_max) * chart_w)

            stroke_attr = f' stroke="{stroke}" stroke-width="1"' if stroke != "none" else ""
            lines.append(
                f'<rect x="{chart_x:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" rx="1" '
                f'fill="{fill}"{stroke_attr}/>'
            )

            if key == "turtles_warm":
                hits = item.get("cache_hits")
                misses = item.get("cache_misses")
                if misses and misses > 0:
                    val_label = f"{fmt_sec(wall_s):<7} {hits} hit, {misses} uncached"
                else:
                    val_label = f"{fmt_sec(wall_s):<7} {viable} cached"
            else:
                j_val = item.get("jobs")
                j_tag = f" (-j {j_val})" if (not key.startswith("turtles") and j_val and j_val != 8) else ""
                val_label = f"{fmt_sec(wall_s):<7} {viable:>4}m  {rate}{j_tag}"

            weight = "600" if key.startswith("turtles") else "400"
            val_color = theme["text_primary"] if key.startswith("turtles") else theme["text_secondary"]
            lines.append(
                f'<text x="{val_x:.1f}" y="{by + 13:.1f}" font-family="{FONT_MONO}" font-size="11" '
                f'font-weight="{weight}" fill="{val_color}" xml:space="preserve">{esc(val_label)}</text>'
            )

            if ref_cm and wall_s > 0 and key == "turtles_cold":
                sp_wall = ref_cm["wall_s"] / wall_s
                sp_rate = (
                    ref_cm["sec_per_viable_mutant"] / item["sec_per_viable_mutant"]
                    if ref_cm.get("sec_per_viable_mutant") and item.get("sec_per_viable_mutant")
                    else None
                )
                tag_txt = f"{fmt_speedup(sp_wall)} wall" + (f" / {fmt_speedup(sp_rate)}/m" if sp_rate else "")
                lines.append(
                    metric_tag(
                        speedup_right_x - 4,
                        by,
                        tag_txt,
                        theme["tag_cold_bg"],
                        theme["tag_cold_border"],
                        theme["tag_cold_text"],
                        h=bar_h,
                    )
                )
            elif ref_cm and wall_s > 0 and key == "turtles_warm":
                sp_warm = ref_cm["wall_s"] / wall_s
                tag_txt = f"{fmt_speedup(sp_warm)} warm"
                lines.append(
                    metric_tag(
                        speedup_right_x - 4,
                        by,
                        tag_txt,
                        theme["tag_warm_bg"],
                        theme["tag_warm_border"],
                        theme["tag_warm_text"],
                        h=bar_h,
                    )
                )

        sep_y = cur_y + band_h + group_gap / 2.0
        if g_idx < len(active_per_target) - 1:
            lines.append(f'<line x1="32" y1="{sep_y:.1f}" x2="{width - 32}" y2="{sep_y:.1f}" stroke="{theme["border"]}" stroke-width="1"/>')

        cur_y += band_h + group_gap

    lines.append(f'<line x1="32" y1="{height - 32}" x2="{width - 32}" y2="{height - 32}" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="32" y="{height - 14}" font-family="{FONT_MONO}" font-size="10" '
        f'fill="{theme["text_muted"]}">{esc(footer_text(env))}</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_v055_vs_v053(summary: dict[str, Any], mode: str) -> str:
    """Release-over-release IBM Carbon chart: turtles 0.5.5 vs 0.5.3 across all 7 workloads."""
    theme = THEMES[mode]
    env = summary.get("environment", {})
    rows = summary.get("v055_vs_v053_workloads", [])
    if not rows:
        return ""

    width = 1080
    left_x = 32
    chart_x = 196
    chart_w = 240
    col_cold_x = 576
    col_warm_x = 724
    col_out_x = 872
    col_tag_right_x = width - 32

    bar_h = 13
    bar_gap = 4
    group_pad_v = 9
    group_gap = 10

    legend_y = 98
    col_hdr_y = 126
    body_top = 136
    footer_h = 54
    inner_h = bar_h * 4 + bar_gap * 3
    band_h = inner_h + group_pad_v * 2
    height = body_top + len(rows) * (band_h + group_gap) + footer_h

    lines = svg_frame(
        width,
        height,
        theme,
        kicker="RELEASE DELTA  /  TURTLES 0.5.5 VS 0.5.3 (CLEAN-ROOM BENCHMARK)",
        title="v0.5.5 Performance, Partial Warm-Cache Reuse, and outcomes.jsonl v4 Savings",
        subtitle="Parallel Stage-2 const fn (4.27x uuid cold), verified binary warm reuse (1.6-3.7x warm), and interned outcomes (-31% to -78%).",
    )

    legend_items = [
        ("0.5.3 cold", theme["v053_cold"]),
        ("0.5.5 cold", theme["turtles_cold"]),
        ("0.5.3 warm", theme["v053_warm"]),
        ("0.5.5 warm (v8 partial reuse)", theme["turtles_warm"]),
    ]
    lx = float(left_x)
    for label, color in legend_items:
        lines.append(f'<rect x="{lx:.1f}" y="{legend_y - 9:.1f}" width="10" height="10" rx="1" fill="{color}"/>')
        lines.append(
            f'<text x="{lx + 16:.1f}" y="{legend_y:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.5 + 34

    lines.append(f'<line x1="32" y1="112" x2="{width - 32}" y2="112" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="{left_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WORKLOAD</text>'
    )
    lines.append(
        f'<text x="{chart_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WALL TIME (SCALED PER TARGET)</text>'
    )
    lines.append(
        f'<text x="{col_cold_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">COLD 0.5.3 -> 0.5.5</text>'
    )
    lines.append(
        f'<text x="{col_warm_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WARM 0.5.3 -> 0.5.5</text>'
    )
    lines.append(
        f'<text x="{col_out_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">OUTCOMES v3 -> v4</text>'
    )
    lines.append(
        f'<text x="{col_tag_right_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WARM / UNVIABLE DELTA</text>'
    )
    lines.append(f'<line x1="32" y1="{body_top}" x2="{width - 32}" y2="{body_top}" stroke="{theme["divider"]}" stroke-width="1"/>')

    grid_bottom = height - footer_h - 4
    for pct in (0, 25, 50, 75, 100):
        gx = chart_x + (pct / 100.0) * chart_w
        stroke_c = theme["divider"] if pct == 0 else theme["grid"]
        lines.append(
            f'<line x1="{gx:.1f}" y1="{body_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{stroke_c}" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10" fill="{theme["text_muted"]}">{pct}%</text>'
        )

    cur_y = float(body_top + 6)
    for g_idx, row in enumerate(rows):
        c53 = float(row["cold_053_s"])
        c55 = float(row["cold_055_s"])
        w53 = float(row["warm_053_s"])
        w55 = float(row["warm_055_s"])
        local_max = max(c53, c55, w53, w55, 0.001)

        if g_idx % 2 == 1:
            lines.append(
                f'<rect x="32" y="{cur_y:.1f}" width="{width - 64}" height="{band_h:.1f}" '
                f'fill="{theme["surface"]}" opacity="0.55"/>'
            )
            for pct in (0, 25, 50, 75, 100):
                gx = chart_x + (pct / 100.0) * chart_w
                stroke_c = theme["divider"] if pct == 0 else theme["grid"]
                lines.append(
                    f'<line x1="{gx:.1f}" y1="{cur_y:.1f}" x2="{gx:.1f}" y2="{cur_y + band_h:.1f}" '
                    f'stroke="{stroke_c}" stroke-width="1"/>'
                )

        content_top = cur_y + group_pad_v
        mid_y = content_top + inner_h / 2.0

        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y - 6:.1f}" font-family="{FONT_SANS}" font-size="13" font-weight="600" '
            f'fill="{theme["text_primary"]}">{esc(row["label"])}</text>'
        )
        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y + 10:.1f}" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["text_muted"]}">{esc(row["sublabel"])}</text>'
        )

        bars = [
            (c53, theme["v053_cold"]),
            (c55, theme["turtles_cold"]),
            (w53, theme["v053_warm"]),
            (w55, theme["turtles_warm"]),
        ]
        for b_idx, (val, color) in enumerate(bars):
            by = content_top + b_idx * (bar_h + bar_gap)
            bw = max(3.0, (val / local_max) * chart_w)
            lines.append(f'<rect x="{chart_x:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" rx="1" fill="{color}"/>')

        # Tabular readings aligned cleanly in 2 stacked lines
        cold_str = f"{fmt_sec(c53)} -> {fmt_sec(c55)}"
        warm_str = f"{fmt_sec(w53)} -> {fmt_sec(w55)}"
        out_53_kb = int(round(row["outcomes_053_bytes"] / 1000.0))
        out_55_kb = int(round(row["outcomes_055_bytes"] / 1000.0))
        out_pct = int(round((1.0 - row["outcomes_055_bytes"] / row["outcomes_053_bytes"]) * 100.0))
        out_str = f"{out_53_kb} KB -> {out_55_kb} KB"
        out_sub = f"-{out_pct}% bytes"

        lines.append(
            f'<text x="{col_cold_x}" y="{mid_y - 4:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10.8" '
            f'font-weight="600" fill="{theme["text_primary"]}">{esc(cold_str)}</text>'
        )
        lines.append(
            f'<text x="{col_cold_x}" y="{mid_y + 12:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["text_muted"]}">cold {row["speedup_cold_x"]:.2f}x</text>'
        )

        lines.append(
            f'<text x="{col_warm_x}" y="{mid_y - 4:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10.8" '
            f'font-weight="600" fill="{theme["text_primary"]}">{esc(warm_str)}</text>'
        )
        lines.append(
            f'<text x="{col_warm_x}" y="{mid_y + 12:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["turtles_warm"]}">warm {row["speedup_warm_x"]:.2f}x</text>'
        )

        lines.append(
            f'<text x="{col_out_x}" y="{mid_y - 4:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10.8" '
            f'font-weight="600" fill="{theme["text_primary"]}">{esc(out_str)}</text>'
        )
        lines.append(
            f'<text x="{col_out_x}" y="{mid_y + 12:.1f}" text-anchor="end" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["text_muted"]}">{esc(out_sub)}</text>'
        )

        # Right-column tags: warm speedup + non_default_return unviable reduction
        lines.append(
            metric_tag(
                col_tag_right_x - 4,
                mid_y - 20,
                f"{row['speedup_warm_x']:.2f}x warm",
                theme["tag_warm_bg"],
                theme["tag_warm_border"],
                theme["tag_warm_text"],
                h=18.0,
            )
        )
        ndr = int(row["non_default_return_skips"])
        if ndr > 0:
            lines.append(
                metric_tag(
                    col_tag_right_x - 4,
                    mid_y + 2,
                    f"-{ndr} unviable",
                    theme["tag_purple_bg"],
                    theme["tag_purple_border"],
                    theme["tag_purple_text"],
                    h=18.0,
                )
            )
        else:
            lines.append(
                metric_tag(
                    col_tag_right_x - 4,
                    mid_y + 2,
                    f"-{out_pct}% outcomes",
                    theme["tag_cold_bg"],
                    theme["tag_cold_border"],
                    theme["tag_cold_text"],
                    h=18.0,
                )
            )

        sep_y = cur_y + band_h + group_gap / 2.0
        if g_idx < len(rows) - 1:
            lines.append(f'<line x1="32" y1="{sep_y:.1f}" x2="{width - 32}" y2="{sep_y:.1f}" stroke="{theme["border"]}" stroke-width="1"/>')

        cur_y += band_h + group_gap

    lines.append(f'<line x1="32" y1="{height - 32}" x2="{width - 32}" y2="{height - 32}" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="32" y="{height - 14}" font-family="{FONT_MONO}" font-size="10" '
        f'fill="{theme["text_muted"]}">{esc(footer_text(env, "0 missed->caught regressions, -86 unviable sites total", vs_cm=False))}</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_in_diff_pr(summary: dict[str, Any], mode: str) -> str:
    theme = THEMES[mode]
    env = summary.get("environment", {})
    prs = [t["pr_diff_results"] for t in summary.get("targets", []) if t.get("pr_diff_results")]
    if not prs:
        return ""

    width = 1080
    left_x = 32
    chart_x = 264
    chart_w = 400
    val_x = 684
    speedup_right_x = width - 32
    bar_h = 18
    bar_gap = 6
    group_pad_v = 11
    group_gap = 12

    series_defs = [
        ("cargo_mutants_nextest", "cargo-mutants --in-diff", theme["cm_nextest"]),
        ("turtles_cold", "turtles 0.5.5 --in-diff (cold)", theme["turtles_cold"]),
        ("turtles_warm", "turtles 0.5.5 --in-diff (warm v8 cache)", theme["turtles_warm"]),
    ]

    max_val = 0.0
    for pr in prs:
        for key, _, _ in series_defs:
            if key in pr:
                max_val = max(max_val, float(pr[key]["wall_s"]))

    top_val, ticks = nice_max(max_val)
    legend_y = 98
    col_hdr_y = 126
    body_top = 136
    footer_h = 54
    inner_h = len(series_defs) * bar_h + (len(series_defs) - 1) * bar_gap
    band_h = inner_h + group_pad_v * 2
    height = body_top + len(prs) * (band_h + group_gap) + footer_h

    lines = svg_frame(
        width,
        height,
        theme,
        kicker="CI TURNAROUND  /  PULL-REQUEST DIFF MODE (--in-diff)",
        title="Pull-Request Diff Mode Turnaround on Real Upstream Commits",
        subtitle="Pure-Rust unified-diff scoping with surgical package derivation and pure-deletion neighbor selection.",
    )

    lx = float(left_x)
    for _key, label, fill in series_defs:
        lines.append(f'<rect x="{lx:.1f}" y="{legend_y - 9:.1f}" width="10" height="10" rx="1" fill="{fill}"/>')
        lines.append(
            f'<text x="{lx + 16:.1f}" y="{legend_y:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.5 + 36

    lines.append(f'<line x1="32" y1="112" x2="{width - 32}" y2="112" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="{left_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">UPSTREAM PR DIFF</text>'
    )
    lines.append(
        f'<text x="{chart_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">WALL-CLOCK SECONDS</text>'
    )
    lines.append(
        f'<text x="{val_x}" y="{col_hdr_y}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">MEASURED</text>'
    )
    lines.append(
        f'<text x="{speedup_right_x}" y="{col_hdr_y}" text-anchor="end" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" '
        f'letter-spacing="0.8" fill="{theme["text_muted"]}">SPEEDUP</text>'
    )
    lines.append(f'<line x1="32" y1="{body_top}" x2="{width - 32}" y2="{body_top}" stroke="{theme["divider"]}" stroke-width="1"/>')

    grid_bottom = height - footer_h - 4
    for tick in ticks:
        gx = chart_x + (tick / top_val) * chart_w
        stroke_c = theme["divider"] if tick == 0 else theme["grid"]
        lines.append(
            f'<line x1="{gx:.1f}" y1="{body_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{stroke_c}" stroke-width="1"/>'
        )
        tick_lbl = f"{int(round(tick))}s" if abs(tick - round(tick)) < 1e-6 else fmt_sec(tick)
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10" fill="{theme["text_muted"]}">{tick_lbl}</text>'
        )

    cur_y = float(body_top + 6)
    for g_idx, pr in enumerate(prs):
        if g_idx % 2 == 1:
            lines.append(
                f'<rect x="32" y="{cur_y:.1f}" width="{width - 64}" height="{band_h:.1f}" '
                f'fill="{theme["surface"]}" opacity="0.55"/>'
            )
            for tick in ticks:
                gx = chart_x + (tick / top_val) * chart_w
                stroke_c = theme["divider"] if tick == 0 else theme["grid"]
                lines.append(
                    f'<line x1="{gx:.1f}" y1="{cur_y:.1f}" x2="{gx:.1f}" y2="{cur_y + band_h:.1f}" '
                    f'stroke="{stroke_c}" stroke-width="1"/>'
                )

        content_top = cur_y + group_pad_v
        mid_y = content_top + inner_h / 2.0

        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y - 8:.1f}" font-family="{FONT_SANS}" font-size="13" font-weight="600" '
            f'fill="{theme["text_primary"]}">{esc(pr["label"])}</text>'
        )
        title_trim = pr["title"][:30] + ("..." if len(pr["title"]) > 30 else "")
        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y + 8:.1f}" font-family="{FONT_SANS}" font-size="10.5" '
            f'fill="{theme["text_secondary"]}">{esc(title_trim)}</text>'
        )
        lines.append(
            f'<text x="{left_x + 4}" y="{mid_y + 23:.1f}" font-family="{FONT_MONO}" font-size="10" '
            f'fill="{theme["text_muted"]}">commit {esc(pr["head"][:7])}</text>'
        )

        ref = pr["cargo_mutants_nextest"]
        for idx, (key, _label, fill) in enumerate(series_defs):
            item = pr[key]
            wall_s = float(item["wall_s"])
            viable = int(item["counts"]["viable"])
            by = content_top + idx * (bar_h + bar_gap)
            bw = max(3.0, (wall_s / top_val) * chart_w)
            lines.append(
                f'<rect x="{chart_x:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" rx="1" fill="{fill}"/>'
            )
            val_txt = (
                f"{fmt_sec(wall_s):<7} ({viable}m)"
                if key != "turtles_warm"
                else f"{fmt_sec(wall_s):<7} (100% cached)"
            )
            weight = "600" if key.startswith("turtles") else "400"
            col = theme["text_primary"] if key.startswith("turtles") else theme["text_secondary"]
            lines.append(
                f'<text x="{val_x:.1f}" y="{by + 13:.1f}" font-family="{FONT_MONO}" font-size="11" '
                f'font-weight="{weight}" fill="{col}" xml:space="preserve">{esc(val_txt)}</text>'
            )
            if wall_s > 0 and key == "turtles_cold":
                sp = ref["wall_s"] / wall_s
                lines.append(
                    metric_tag(
                        speedup_right_x - 4,
                        by,
                        f"{fmt_speedup(sp)} cold",
                        theme["tag_cold_bg"],
                        theme["tag_cold_border"],
                        theme["tag_cold_text"],
                        h=bar_h,
                    )
                )
            elif wall_s > 0 and key == "turtles_warm":
                sp = ref["wall_s"] / wall_s
                lines.append(
                    metric_tag(
                        speedup_right_x - 4,
                        by,
                        f"{fmt_speedup(sp)} warm",
                        theme["tag_warm_bg"],
                        theme["tag_warm_border"],
                        theme["tag_warm_text"],
                        h=bar_h,
                    )
                )

        sep_y = cur_y + band_h + group_gap / 2.0
        if g_idx < len(prs) - 1:
            lines.append(f'<line x1="32" y1="{sep_y:.1f}" x2="{width - 32}" y2="{sep_y:.1f}" stroke="{theme["border"]}" stroke-width="1"/>')

        cur_y += band_h + group_gap

    lines.append(f'<line x1="32" y1="{height - 32}" x2="{width - 32}" y2="{height - 32}" stroke="{theme["border"]}" stroke-width="1"/>')
    lines.append(
        f'<text x="32" y="{height - 14}" font-family="{FONT_MONO}" font-size="10" '
        f'fill="{theme["text_muted"]}">{esc(footer_text(env, "Real upstream PR diffs"))}</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def svg_to_png(svg_path: Path, png_path: Path, zoom: float = 2.0) -> None:
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        subprocess.run(
            [rsvg, "--zoom", str(zoom), "-f", "png", "-o", str(png_path), str(svg_path)],
            check=True,
        )
        return
    magick = shutil.which("magick") or shutil.which("convert")
    if magick:
        subprocess.run(
            [magick, "-density", str(int(96 * zoom)), str(svg_path), str(png_path)],
            check=True,
        )
        return
    print(f"[warn] Neither rsvg-convert nor magick found; skipped PNG export for {svg_path.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Render IBM Carbon light/dark SVG and @2x PNG charts from summary.json.")
    parser.add_argument("--input", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--zoom", type=float, default=2.0, help="PNG DPI scale factor (default: 2.0 = @2x)")
    args = parser.parse_args()

    summary = json.loads(args.input.read_text(encoding="utf-8"))
    args.out_dir.mkdir(parents=True, exist_ok=True)

    generators = [
        ("hero-cold-warm", render_hero_cold_warm),
        ("v055-vs-v053", render_v055_vs_v053),
        ("in-diff-pr", render_in_diff_pr),
    ]

    written: list[Path] = []
    for name, fn in generators:
        for mode in ("light", "dark"):
            svg_text = fn(summary, mode)
            if not svg_text:
                continue
            svg_path = args.out_dir / f"{name}-{mode}.svg"
            png_path = args.out_dir / f"{name}-{mode}.png"
            svg_path.write_text(svg_text, encoding="utf-8")
            svg_to_png(svg_path, png_path, zoom=args.zoom)
            written.extend([svg_path, png_path])

    print(f"Generated {len(written)} chart files in {args.out_dir}")
    for p in written:
        print(f"  - {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
