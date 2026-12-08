#!/usr/bin/env python3
"""Publication-grade Astral/uv-style SVG & @2x PNG chart generator for turtles benchmarks.

Reads benchmarks/results/summary.json and generates dual-theme (light + dark)
SVG charts suitable for GitHub README <picture> tags plus crisp @2x high-DPI PNGs
via rsvg-convert (or ImageMagick fallback):

  1. hero-cold-warm-{light,dark}.{svg,png}
     Grouped horizontal bars (scaled per crate relative to its slowest baseline so
     50s crates and 1,000s+ crates remain equally legible) with exact wall-clock
     times, viable mutant counts, s/mutant rates, and speedup pill badges.
  2. compile-vs-exec-{light,dark}.{svg,png}
     Stacked horizontal bars (scaled per crate): Compile/Build vs. Baseline vs.
     Mutant Test Execution showing why single-build schemata cut compile overhead.
  3. in-diff-pr-{light,dark}.{svg,png}
     Pull-request diff mode (--in-diff) turnaround time on real upstream commits.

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

FONT_SANS = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
FONT_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"


THEMES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#ffffff",
        "card_bg": "#f8fafc",
        "border": "#e2e8f0",
        "grid": "#e2e8f0",
        "text_primary": "#0f172a",
        "text_secondary": "#475569",
        "text_muted": "#64748b",
        "turtles_cold_a": "#10b981",
        "turtles_cold_b": "#059669",
        "turtles_warm_a": "#06b6d4",
        "turtles_warm_b": "#0284c7",
        "cm_nextest": "#64748b",
        "cm_default": "#cbd5e1",
        "cm_default_stroke": "#94a3b8",
        "pill_bg": "#ecfdf5",
        "pill_border": "#a7f3d0",
        "pill_text": "#047857",
        "pill_warm_bg": "#ecfeff",
        "pill_warm_border": "#a5f3fc",
        "pill_warm_text": "#0e7490",
        "compile_color": "#f97316",
        "baseline_color": "#6366f1",
        "exec_color": "#10b981",
    },
    "dark": {
        "bg": "#0d1117",
        "card_bg": "#161b22",
        "border": "#30363d",
        "grid": "#21262d",
        "text_primary": "#f0f6fc",
        "text_secondary": "#9da7b3",
        "text_muted": "#7d8590",
        "turtles_cold_a": "#34d399",
        "turtles_cold_b": "#10b981",
        "turtles_warm_a": "#22d3ee",
        "turtles_warm_b": "#0ea5e9",
        "cm_nextest": "#6e7681",
        "cm_default": "#30363d",
        "cm_default_stroke": "#484f58",
        "pill_bg": "#064e3b",
        "pill_border": "#059669",
        "pill_text": "#6ee7b7",
        "pill_warm_bg": "#083344",
        "pill_warm_border": "#0891b2",
        "pill_warm_text": "#67e8f9",
        "compile_color": "#fb923c",
        "baseline_color": "#818cf8",
        "exec_color": "#34d399",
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
        if top >= raw_max * 1.04:
            step = top / 4.0
            return top, [step * i for i in range(5)]
    top = 10.0 * base
    step = top / 4.0
    return top, [step * i for i in range(5)]


def footer_text(env: dict[str, Any], extra: str = "") -> str:
    cpu = env.get("cpu_model", "Linux x86_64").replace(" Processor", "").strip()
    jobs = env.get("jobs", 8)
    t_ver = env.get("turtles", "turtles")
    cm_ver = env.get("cargo_mutants", "cargo-mutants")
    parts = [f"{cpu}", f"-j {jobs}", f"{t_ver} vs {cm_ver}", "Lower is better"]
    if extra:
        parts.append(extra)
    return "  ·  ".join(parts)


def svg_header(width: int, height: int, theme: dict[str, str], uid: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img">',
        "<defs>",
        f'  <linearGradient id="grad-cold-{uid}" x1="0%" y1="0%" x2="100%" y2="0%">',
        f'    <stop offset="0%" stop-color="{theme["turtles_cold_a"]}"/>',
        f'    <stop offset="100%" stop-color="{theme["turtles_cold_b"]}"/>',
        "  </linearGradient>",
        f'  <linearGradient id="grad-warm-{uid}" x1="0%" y1="0%" x2="100%" y2="0%">',
        f'    <stop offset="0%" stop-color="{theme["turtles_warm_a"]}"/>',
        f'    <stop offset="100%" stop-color="{theme["turtles_warm_b"]}"/>',
        "  </linearGradient>",
        "</defs>",
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="14" '
        f'fill="{theme["bg"]}" stroke="{theme["border"]}" stroke-width="1"/>',
    ]


def pill_badge(
    x: float,
    y: float,
    text: str,
    bg: str,
    border: str,
    fg: str,
) -> tuple[str, float]:
    pad_x = 9
    w = max(60, int(len(text) * 6.8 + pad_x * 2))
    h = 19
    svg = (
        f'<g transform="translate({x:.1f},{y:.1f})">'
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="9.5" fill="{bg}" stroke="{border}" stroke-width="1"/>'
        f'<text x="{w / 2:.1f}" y="13" text-anchor="middle" font-family="{FONT_MONO}" '
        f'font-size="10.5" font-weight="700" fill="{fg}">{esc(text)}</text>'
        "</g>"
    )
    return svg, w


def render_hero_cold_warm(summary: dict[str, Any], mode: str) -> str:
    theme = THEMES[mode]
    env = summary.get("environment", {})
    targets = [t for t in summary.get("targets", []) if t.get("results")]

    width = 980
    left_label_w = 195
    chart_x = left_label_w + 18
    chart_w = 375
    bar_h = 20
    bar_gap = 6
    group_gap = 26

    series_defs = [
        ("cargo_mutants_default", "cargo-mutants (cargo test)", theme["cm_default"], theme["cm_default_stroke"]),
        ("cargo_mutants_nextest", "cargo-mutants (nextest)", theme["cm_nextest"], "none"),
        ("turtles_cold", "turtles (cold, single-build)", f"url(#grad-cold-hero-{mode})", "none"),
        ("turtles_warm", "turtles (warm BLAKE3 cache)", f"url(#grad-warm-hero-{mode})", "none"),
    ]

    active_per_target = []
    for t in targets:
        res = t["results"]
        present = [s for s in series_defs if s[0] in res]
        active_per_target.append((t, present))

    header_h = 112
    footer_h = 44
    body_h = 0
    for _t, present in active_per_target:
        body_h += len(present) * bar_h + max(0, len(present) - 1) * bar_gap + group_gap
    height = header_h + body_h + footer_h

    lines = svg_header(width, height, theme, f"hero-{mode}")

    lines.append(
        f'<text x="28" y="38" font-family="{FONT_SANS}" font-size="20" font-weight="700" '
        f'fill="{theme["text_primary"]}">Mutation Testing Wall-Clock Time (Public Rust Crates)</text>'
    )
    lines.append(
        f'<text x="28" y="60" font-family="{FONT_SANS}" font-size="12.5" '
        f'fill="{theme["text_secondary"]}">Bars scaled per crate relative to slowest baseline · Exact wall time, viable mutants, s/mutant &amp; -j labeled</text>'
    )

    lx = 28.0
    ly = 84.0
    for _key, label, fill, stroke in series_defs:
        stroke_attr = f' stroke="{stroke}" stroke-width="1"' if stroke != "none" else ""
        lines.append(
            f'<rect x="{lx:.1f}" y="{ly - 10:.1f}" width="12" height="12" rx="3" fill="{fill}"{stroke_attr}/>'
        )
        lines.append(
            f'<text x="{lx + 18:.1f}" y="{ly:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'font-weight="500" fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.5 + 36

    # Relative percentage gridlines (0%..100%)
    grid_top = header_h - 6
    grid_bottom = height - footer_h - 8
    for pct in (0, 25, 50, 75, 100):
        gx = chart_x + (pct / 100.0) * chart_w
        lines.append(
            f'<line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{theme["grid"]}" stroke-width="1" stroke-dasharray="3,4"/>'
        )
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10.5" fill="{theme["text_muted"]}">{pct}%</text>'
        )

    cur_y = float(header_h + 6)
    for t, present in active_per_target:
        res = t["results"]
        local_max = max(float(res[key]["wall_s"]) for key, _, _, _ in present)
        if local_max <= 0:
            local_max = 1.0

        group_h = len(present) * bar_h + max(0, len(present) - 1) * bar_gap
        mid_y = cur_y + group_h / 2.0

        lines.append(
            f'<rect x="18" y="{cur_y - 8:.1f}" width="{width - 36}" height="{group_h + 16:.1f}" rx="8" '
            f'fill="{theme["card_bg"]}" opacity="0.55"/>'
        )

        lines.append(
            f'<text x="32" y="{mid_y - 4:.1f}" font-family="{FONT_SANS}" font-size="14" font-weight="700" '
            f'fill="{theme["text_primary"]}">{esc(t["label"])}</text>'
        )
        lines.append(
            f'<text x="32" y="{mid_y + 13:.1f}" font-family="{FONT_SANS}" font-size="11" '
            f'fill="{theme["text_muted"]}">{esc(t["tier"])}</text>'
        )
        lines.append(
            f'<text x="32" y="{mid_y + 27:.1f}" font-family="{FONT_MONO}" font-size="9.8" '
            f'fill="{theme["text_muted"]}">@{esc(t["commit"][:7])}</text>'
        )

        cm_candidates = [res[k] for k in ("cargo_mutants_default", "cargo_mutants_nextest") if k in res]
        ref_cm = min(cm_candidates, key=lambda item: float(item["wall_s"])) if cm_candidates else None

        for idx, (key, _label, fill, stroke) in enumerate(present):
            item = res[key]
            wall_s = float(item["wall_s"])
            viable = int(item["counts"]["viable"])
            rate = fmt_rate(item.get("sec_per_viable_mutant"))
            by = cur_y + idx * (bar_h + bar_gap)
            bw = max(5.0, (wall_s / local_max) * chart_w)

            stroke_attr = f' stroke="{stroke}" stroke-width="1"' if stroke != "none" else ""
            lines.append(
                f'<rect x="{chart_x:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" rx="5" '
                f'fill="{fill}"{stroke_attr}/>'
            )

            val_x = chart_x + bw + 9
            if key == "turtles_warm":
                hits = item.get("cache_hits")
                misses = item.get("cache_misses")
                if misses and misses > 0:
                    val_label = f"{fmt_sec(wall_s)} ({hits} hit · {misses} uncached)"
                else:
                    val_label = f"{fmt_sec(wall_s)} ({viable} cached)"
            else:
                j_val = item.get("jobs")
                j_tag = f" · -j {j_val}" if (not key.startswith("turtles") and j_val and j_val != 8) else ""
                val_label = f"{fmt_sec(wall_s)} ({viable}m · {rate}{j_tag})"
            weight = "700" if key.startswith("turtles") else "500"
            val_color = theme["text_primary"] if key.startswith("turtles") else theme["text_secondary"]
            lines.append(
                f'<text x="{val_x:.1f}" y="{by + 14:.1f}" font-family="{FONT_MONO}" font-size="11" '
                f'font-weight="{weight}" fill="{val_color}">{esc(val_label)}</text>'
            )

            if ref_cm and wall_s > 0 and key == "turtles_cold":
                sp_wall = ref_cm["wall_s"] / wall_s
                sp_rate = (
                    ref_cm["sec_per_viable_mutant"] / item["sec_per_viable_mutant"]
                    if ref_cm.get("sec_per_viable_mutant") and item.get("sec_per_viable_mutant")
                    else None
                )
                pill_txt = f"{fmt_speedup(sp_wall)} wall" + (f" · {fmt_speedup(sp_rate)}/m" if sp_rate else "")
                est_text_w = len(val_label) * 6.7
                pill_x = val_x + est_text_w + 10
                badge_svg, bw_pill = pill_badge(
                    0, 0, pill_txt, theme["pill_bg"], theme["pill_border"], theme["pill_text"]
                )
                pill_x = min(width - bw_pill - 28, pill_x)
                badge_svg, _ = pill_badge(
                    pill_x, by + 0.5, pill_txt, theme["pill_bg"], theme["pill_border"], theme["pill_text"]
                )
                lines.append(badge_svg)
            elif ref_cm and wall_s > 0 and key == "turtles_warm":
                sp_warm = ref_cm["wall_s"] / wall_s
                has_misses = bool(item.get("cache_misses"))
                pill_txt = (
                    f"{fmt_speedup(sp_warm)} warm"
                    if (has_misses or sp_warm < 10.0)
                    else f"{fmt_speedup(sp_warm)} cached"
                )
                est_text_w = len(val_label) * 6.7
                pill_x = val_x + est_text_w + 10
                _, bw_pill = pill_badge(
                    0, 0, pill_txt, theme["pill_warm_bg"], theme["pill_warm_border"], theme["pill_warm_text"]
                )
                pill_x = min(width - bw_pill - 28, pill_x)
                badge_svg, _ = pill_badge(
                    pill_x,
                    by + 0.5,
                    pill_txt,
                    theme["pill_warm_bg"],
                    theme["pill_warm_border"],
                    theme["pill_warm_text"],
                )
                lines.append(badge_svg)

        cur_y += group_h + group_gap

    lines.append(
        f'<text x="28" y="{height - 14}" font-family="{FONT_SANS}" font-size="10.5" '
        f'fill="{theme["text_muted"]}">{esc(footer_text(env, "Speedup pills vs. fastest cargo-mutants mode"))}</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_compile_vs_exec(summary: dict[str, Any], mode: str) -> str:
    theme = THEMES[mode]
    env = summary.get("environment", {})
    targets = [
        t
        for t in summary.get("targets", [])
        if "turtles_cold" in t.get("results", {})
        and ("cargo_mutants_nextest" in t.get("results", {}) or "cargo_mutants_default" in t.get("results", {}))
    ]

    width = 980
    left_w = 220
    chart_x = left_w + 14
    chart_w = 395
    bar_h = 22
    bar_gap = 8
    group_gap = 26

    rows_data = []
    for t in targets:
        res = t["results"]
        cm_candidates = [res[k] for k in ("cargo_mutants_default", "cargo_mutants_nextest") if k in res]
        cm = min(cm_candidates, key=lambda item: float(item["wall_s"]))
        tc = res["turtles_cold"]
        rows_data.append((t, cm, tc))

    header_h = 112
    footer_h = 44
    group_h = bar_h * 2 + bar_gap
    height = header_h + len(rows_data) * (group_h + group_gap) + footer_h

    lines = svg_header(width, height, theme, f"stack-{mode}")
    lines.append(
        f'<text x="28" y="38" font-family="{FONT_SANS}" font-size="20" font-weight="700" '
        f'fill="{theme["text_primary"]}">Where the Time Goes: Compile vs. Test Execution</text>'
    )
    lines.append(
        f'<text x="28" y="60" font-family="{FONT_SANS}" font-size="12.5" '
        f'fill="{theme["text_secondary"]}">Bars scaled per crate relative to cargo-mutants (fastest mode) · Single-build schemata collapse repeated builds</text>'
    )

    legend_items = [
        ("Compile / Build", theme["compile_color"]),
        ("Baseline + Reach", theme["baseline_color"]),
        ("Mutant Test Execution", theme["exec_color"]),
    ]
    lx = 28.0
    ly = 84.0
    for label, color in legend_items:
        lines.append(f'<rect x="{lx:.1f}" y="{ly - 10:.1f}" width="12" height="12" rx="3" fill="{color}"/>')
        lines.append(
            f'<text x="{lx + 18:.1f}" y="{ly:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'font-weight="500" fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.8 + 42

    grid_top = header_h - 6
    grid_bottom = height - footer_h - 8
    for pct in (0, 25, 50, 75, 100):
        gx = chart_x + (pct / 100.0) * chart_w
        lines.append(
            f'<line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{theme["grid"]}" stroke-width="1" stroke-dasharray="3,4"/>'
        )
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10.5" fill="{theme["text_muted"]}">{pct}%</text>'
        )

    cur_y = float(header_h + 6)
    for t, cm, tc in rows_data:
        local_max = max(float(cm["wall_s"]), float(tc["wall_s"]), 0.001)
        lines.append(
            f'<rect x="18" y="{cur_y - 7:.1f}" width="{width - 36}" height="{group_h + 14:.1f}" rx="8" '
            f'fill="{theme["card_bg"]}" opacity="0.55"/>'
        )

        pair = [
            (f"{t['label']} · cargo-mutants", cm, False),
            (f"{t['label']} · turtles (cold)", tc, True),
        ]
        for idx, (row_label, item, is_turtles) in enumerate(pair):
            by = cur_y + idx * (bar_h + bar_gap)
            weight = "700" if is_turtles else "500"
            col = theme["text_primary"] if is_turtles else theme["text_secondary"]
            lines.append(
                f'<text x="30" y="{by + 15:.1f}" font-family="{FONT_SANS}" font-size="12" '
                f'font-weight="{weight}" fill="{col}">{esc(row_label)}</text>'
            )

            comp_s = float(item.get("compile_s", 0.0))
            base_s = float(item.get("baseline_s", 0.0))
            exec_s = float(item.get("exec_s", 0.0))
            wall_s = float(item.get("wall_s", comp_s + base_s + exec_s))
            total_parts = max(comp_s + base_s + exec_s, 0.001)
            bar_px = max(6.0, (wall_s / local_max) * chart_w)
            scale = bar_px / total_parts

            sx = float(chart_x)
            for seg_s, seg_col in (
                (comp_s, theme["compile_color"]),
                (base_s, theme["baseline_color"]),
                (exec_s, theme["exec_color"]),
            ):
                sw = seg_s * scale
                if sw >= 1.2:
                    lines.append(
                        f'<rect x="{sx:.1f}" y="{by:.1f}" width="{sw:.1f}" height="{bar_h}" rx="3" fill="{seg_col}"/>'
                    )
                    sx += sw
            end_x = max(sx, chart_x + bar_px)

            comp_pct = int(round((comp_s / total_parts) * 100)) if total_parts > 0 else 0
            ann = f"{fmt_sec(wall_s)}  ({comp_pct}% build: {fmt_sec(comp_s)} / {fmt_sec(exec_s)} exec)"
            lines.append(
                f'<text x="{end_x + 10:.1f}" y="{by + 15:.1f}" font-family="{FONT_MONO}" '
                f'font-size="10.5" font-weight="{weight}" fill="{col}">{esc(ann)}</text>'
            )

        cur_y += group_h + group_gap

    lines.append(
        f'<text x="28" y="{height - 14}" font-family="{FONT_SANS}" font-size="10.5" '
        f'fill="{theme["text_muted"]}">{esc(footer_text(env, "cargo-mutants build/test split derived from outcomes.json phase_results"))}</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_in_diff_pr(summary: dict[str, Any], mode: str) -> str:
    theme = THEMES[mode]
    env = summary.get("environment", {})
    prs = [t["pr_diff_results"] for t in summary.get("targets", []) if t.get("pr_diff_results")]
    if not prs:
        return ""

    width = 980
    left_w = 225
    chart_x = left_w + 15
    chart_w = 435
    bar_h = 20
    bar_gap = 6
    group_gap = 28

    series_defs = [
        ("cargo_mutants_nextest", "cargo-mutants --in-diff", theme["cm_nextest"]),
        ("turtles_cold", "turtles --in-diff (cold)", f"url(#grad-cold-diff-{mode})"),
        ("turtles_warm", "turtles --in-diff (warm cache)", f"url(#grad-warm-diff-{mode})"),
    ]

    max_val = 0.0
    for pr in prs:
        for key, _, _ in series_defs:
            if key in pr:
                max_val = max(max_val, float(pr[key]["wall_s"]))

    top_val, ticks = nice_max(max_val)
    header_h = 112
    footer_h = 44
    group_h = len(series_defs) * bar_h + (len(series_defs) - 1) * bar_gap
    height = header_h + len(prs) * (group_h + group_gap) + footer_h

    lines = svg_header(width, height, theme, f"diff-{mode}")
    lines.append(
        f'<text x="28" y="38" font-family="{FONT_SANS}" font-size="20" font-weight="700" '
        f'fill="{theme["text_primary"]}">Pull-Request Diff Mode (--in-diff) CI Turnaround</text>'
    )
    lines.append(
        f'<text x="28" y="60" font-family="{FONT_SANS}" font-size="12.5" '
        f'fill="{theme["text_secondary"]}">Pure-Rust unified-diff scoping on real upstream diffs · Zero external git/coverage binaries required</text>'
    )

    lx = 28.0
    ly = 84.0
    for _key, label, fill in series_defs:
        lines.append(f'<rect x="{lx:.1f}" y="{ly - 10:.1f}" width="12" height="12" rx="3" fill="{fill}"/>')
        lines.append(
            f'<text x="{lx + 18:.1f}" y="{ly:.1f}" font-family="{FONT_SANS}" font-size="11.5" '
            f'font-weight="500" fill="{theme["text_secondary"]}">{esc(label)}</text>'
        )
        lx += len(label) * 6.5 + 38

    grid_top = header_h - 6
    grid_bottom = height - footer_h - 8
    for tick in ticks:
        gx = chart_x + (tick / top_val) * chart_w
        lines.append(
            f'<line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bottom}" '
            f'stroke="{theme["grid"]}" stroke-width="1" stroke-dasharray="3,4"/>'
        )
        lines.append(
            f'<text x="{gx:.1f}" y="{grid_bottom + 15}" text-anchor="middle" font-family="{FONT_MONO}" '
            f'font-size="10.5" fill="{theme["text_muted"]}">{fmt_sec(tick)}</text>'
        )

    cur_y = float(header_h + 6)
    for pr in prs:
        mid_y = cur_y + group_h / 2.0
        lines.append(
            f'<rect x="18" y="{cur_y - 8:.1f}" width="{width - 36}" height="{group_h + 16:.1f}" rx="8" '
            f'fill="{theme["card_bg"]}" opacity="0.55"/>'
        )
        lines.append(
            f'<text x="30" y="{mid_y - 6:.1f}" font-family="{FONT_SANS}" font-size="13.5" font-weight="700" '
            f'fill="{theme["text_primary"]}">{esc(pr["label"])}</text>'
        )
        title_trim = pr["title"][:28] + ("…" if len(pr["title"]) > 28 else "")
        lines.append(
            f'<text x="30" y="{mid_y + 11:.1f}" font-family="{FONT_SANS}" font-size="10.5" '
            f'fill="{theme["text_muted"]}">{esc(title_trim)}</text>'
        )
        lines.append(
            f'<text x="30" y="{mid_y + 25:.1f}" font-family="{FONT_MONO}" font-size="9.8" '
            f'fill="{theme["text_muted"]}">commit {esc(pr["head"][:7])}</text>'
        )

        ref = pr["cargo_mutants_nextest"]
        for idx, (key, _label, fill) in enumerate(series_defs):
            item = pr[key]
            wall_s = float(item["wall_s"])
            viable = int(item["counts"]["viable"])
            by = cur_y + idx * (bar_h + bar_gap)
            bw = max(5.0, (wall_s / top_val) * chart_w)
            lines.append(
                f'<rect x="{chart_x:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" rx="5" fill="{fill}"/>'
            )
            val_x = chart_x + bw + 9
            val_txt = f"{fmt_sec(wall_s)} ({viable}m)" if key != "turtles_warm" else f"{fmt_sec(wall_s)} (cached)"
            weight = "700" if key.startswith("turtles") else "500"
            col = theme["text_primary"] if key.startswith("turtles") else theme["text_secondary"]
            lines.append(
                f'<text x="{val_x:.1f}" y="{by + 14:.1f}" font-family="{FONT_MONO}" font-size="11" '
                f'font-weight="{weight}" fill="{col}">{esc(val_txt)}</text>'
            )
            if wall_s > 0 and key == "turtles_cold":
                sp = ref["wall_s"] / wall_s
                pill_txt = f"{fmt_speedup(sp)} faster"
                _, bw_p = pill_badge(0, 0, pill_txt, theme["pill_bg"], theme["pill_border"], theme["pill_text"])
                pill_x = min(width - bw_p - 28, val_x + len(val_txt) * 6.8 + 10)
                badge_svg, _ = pill_badge(
                    pill_x, by + 0.5, pill_txt, theme["pill_bg"], theme["pill_border"], theme["pill_text"]
                )
                lines.append(badge_svg)
            elif wall_s > 0 and key == "turtles_warm":
                sp = ref["wall_s"] / wall_s
                pill_txt = f"{fmt_speedup(sp)} cached"
                _, bw_p = pill_badge(
                    0, 0, pill_txt, theme["pill_warm_bg"], theme["pill_warm_border"], theme["pill_warm_text"]
                )
                pill_x = min(width - bw_p - 28, val_x + len(val_txt) * 6.8 + 10)
                badge_svg, _ = pill_badge(
                    pill_x,
                    by + 0.5,
                    pill_txt,
                    theme["pill_warm_bg"],
                    theme["pill_warm_border"],
                    theme["pill_warm_text"],
                )
                lines.append(badge_svg)

        cur_y += group_h + group_gap

    lines.append(
        f'<text x="28" y="{height - 14}" font-family="{FONT_SANS}" font-size="10.5" '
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
    parser = argparse.ArgumentParser(description="Render light/dark SVG and @2x PNG charts from benchmark summary.json.")
    parser.add_argument("--input", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--zoom", type=float, default=2.0, help="PNG DPI scale factor (default: 2.0 = @2x)")
    args = parser.parse_args()

    summary = json.loads(args.input.read_text(encoding="utf-8"))
    args.out_dir.mkdir(parents=True, exist_ok=True)

    generators = [
        ("hero-cold-warm", render_hero_cold_warm),
        ("compile-vs-exec", render_compile_vs_exec),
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
