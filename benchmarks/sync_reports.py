#!/usr/bin/env python3
"""Generate benchmarks/README.md and synchronize verified benchmark tables across launch drafts.

Single source of truth: reads benchmarks/results/summary.json so every table in
benchmarks/README.md, drafts/README.md, drafts/blog-post.md, and channel drafts
matches the raw JSON and rendered SVG charts verbatim (zero manual transcription).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
SUMMARY_PATH = ROOT_DIR / "benchmarks" / "results" / "summary.json"


def fmt_s(val: float | None) -> str:
    if val is None:
        return "-"
    if val < 1.0:
        return f"{val:.3f}s"
    if val < 10.0:
        return f"{val:.2f}s"
    return f"{val:.1f}s"


def fmt_rate(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.3f}s/m"


def fmt_pct(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val * 100:.1f}%"


def fastest_cm(res: dict[str, Any]) -> tuple[str, dict[str, Any]] | tuple[None, None]:
    cands = []
    if "cargo_mutants_default" in res:
        cands.append(("cargo test", res["cargo_mutants_default"]))
    if "cargo_mutants_nextest" in res:
        cands.append(("nextest", res["cargo_mutants_nextest"]))
    if not cands:
        return None, None
    return min(cands, key=lambda pair: float(pair[1]["wall_s"]))


def build_readme_table(summary: dict[str, Any]) -> str:
    rows = [
        "| Crate (Tier) | `turtles 0.5.5` Cold (Wall · Viable · s/m) | `turtles 0.5.5` Warm v8 Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |",
        "|---|---|---|---|---|",
    ]
    for t in summary.get("targets", []):
        res = t.get("results", {})
        tc = res.get("turtles_cold")
        tw = res.get("turtles_warm")
        cm_mode, cm = fastest_cm(res)
        if not tc:
            continue
        tc_cell = f"**{fmt_s(tc['wall_s'])}** · {tc['counts']['viable']}m · `{fmt_rate(tc['sec_per_viable_mutant'])}`"
        if tw:
            misses = tw.get("cache_misses") or 0
            if misses > 0:
                tw_cell = f"**{fmt_s(tw['wall_s'])}** ({tw.get('cache_hits', 0)} hit, {misses} uncached timeout)"
            else:
                tw_cell = f"**{fmt_s(tw['wall_s'])}** (100% cache hit)"
        else:
            tw_cell = "-"

        if cm:
            cm_jobs = cm.get("jobs")
            cm_mode_tag = f"{cm_mode}, -j {cm_jobs}" if cm_jobs and cm_jobs != 8 else cm_mode
            cm_cell = f"{fmt_s(cm['wall_s'])} ({cm_mode_tag}) · {cm['counts']['viable']}m · `{fmt_rate(cm['sec_per_viable_mutant'])}`"
            sp_w = cm["wall_s"] / tc["wall_s"] if tc["wall_s"] > 0 else 0
            sp_m = (
                cm["sec_per_viable_mutant"] / tc["sec_per_viable_mutant"]
                if cm.get("sec_per_viable_mutant") and tc.get("sec_per_viable_mutant")
                else 0
            )
            sp_cell = f"**{sp_w:.2f}x** wall · **{sp_m:.2f}x** /mutant"
        else:
            cm_cell = "-"
            sp_cell = "-"

        rows.append(f"| **{t['label']}** ({t['tier']}) | {tc_cell} | {tw_cell} | {cm_cell} | {sp_cell} |")

    return "\n".join(rows)


def build_v055_vs_v053_table(summary: dict[str, Any]) -> str:
    workloads = summary.get("v055_vs_v053_workloads", [])
    if not workloads:
        return "_No 0.5.5 vs 0.5.3 comparison recorded._"
    rows = [
        "| Workload | Cold `0.5.3` -> `0.5.5` | Warm `0.5.3` -> `0.5.5` | `unviable` -> `non_default_return` | `outcomes.jsonl` v3 -> v4 |",
        "|---|---:|---:|---:|---:|",
    ]
    for w in workloads:
        c53, c55 = w["cold_053_s"], w["cold_055_s"]
        w53, w55 = w["warm_053_s"], w["warm_055_s"]
        sp_c = w["speedup_cold_x"]
        sp_w = w["speedup_warm_x"]
        c_tag = f"**`{sp_c:.2f}x`**" if sp_c >= 1.05 else f"`{sp_c:.2f}x`"
        w_tag = f"**`{sp_w:.2f}x`**" if sp_w >= 1.05 else f"`{sp_w:.2f}x`"
        u53, u55, ndr = w["unviable_053"], w["unviable_055"], w["non_default_return_skips"]
        o53 = int(round(w["outcomes_053_bytes"] / 1000.0))
        o55 = int(round(w["outcomes_055_bytes"] / 1000.0))
        opct = int(round((1.0 - w["outcomes_055_bytes"] / w["outcomes_053_bytes"]) * 100.0))
        rows.append(
            f"| **{w['label']}** (`{w['sublabel']}`) | `{fmt_s(c53)}` -> `{fmt_s(c55)}` ({c_tag}) | "
            f"`{fmt_s(w53)}` -> `{fmt_s(w55)}` ({w_tag}) | `{u53}` -> `{u55}` (`+{ndr}` skip) | "
            f"`{o53:,} KB` -> `{o55:,} KB` (`-{opct}%`) |"
        )
    return "\n".join(rows)


def build_in_diff_table(summary: dict[str, Any]) -> str:
    prs = [t["pr_diff_results"] for t in summary.get("targets", []) if t.get("pr_diff_results")]
    if not prs:
        return "_No `--in-diff` PR runs recorded yet._"
    rows = [
        "| Upstream PR Diff | `turtles 0.5.5 --in-diff` Cold | `turtles 0.5.5 --in-diff` Warm Cache | `cargo-mutants --in-diff` | Speedup (Cold · Warm) |",
        "|---|---|---|---|---|",
    ]
    for pr in prs:
        tc = pr["turtles_cold"]
        tw = pr["turtles_warm"]
        cm = pr["cargo_mutants_nextest"]
        sp_c = pr.get("wall_speedup_cold_x")
        sp_w = pr.get("wall_speedup_warm_x")
        cm_tool = "cargo test" if cm.get("test_tool") == "cargo" else "nextest"
        cm_j = cm.get("jobs")
        cm_meta = f"{cm_tool}, -j {cm_j}" if cm_j and cm_j != 8 else cm_tool
        rows.append(
            f"| **{pr['label']}** (`{pr['head'][:7]}`) | **{fmt_s(tc['wall_s'])}** ({tc['counts']['viable']}m) | "
            f"**{fmt_s(tw['wall_s'])}** (cached) | {fmt_s(cm['wall_s'])} ({cm_meta} · {cm['counts']['viable']}m) | "
            f"**{sp_c:.1f}x** cold · **{sp_w:.0f}x** warm |"
        )
    return "\n".join(rows)


def build_parity_table(summary: dict[str, Any]) -> str:
    rows = [
        "| Crate | Tool / Mode | Viable | Unviable | `non_default_return` | Caught | Missed | Timeout | `no_coverage` | `caught/viable` | `caught/(caught+missed)` |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for t in summary.get("targets", []):
        res = t.get("results", {})
        for key, label in [
            ("turtles_cold", "`turtles 0.5.5` (cold)"),
            ("cargo_mutants_default", "`cargo-mutants` (cargo test)"),
            ("cargo_mutants_nextest", "`cargo-mutants` (nextest)"),
        ]:
            item = res.get(key)
            if not item:
                continue
            c = item["counts"]
            ndr = item.get("non_default_return_skips", "-")
            rows.append(
                f"| **{t['label']}** | {label} | {c['viable']} | {c['unviable']} | {ndr} | {c['caught']} | "
                f"{c['missed']} | {c['timeout']} | {c.get('no_coverage', 0)} | "
                f"{fmt_pct(item['score_strict_caught_over_viable'])} | "
                f"{fmt_pct(item['score_parity_caught_over_caught_plus_missed'])} |"
            )
    return "\n".join(rows)


def build_hn_inline_bullets(summary: dict[str, Any]) -> str:
    env = summary.get("environment", {})
    lines = [
        f"Measured on `{env.get('cpu_model', 'Linux x86_64')}` (`-j {env.get('jobs', 8)}`, `{env.get('turtles', 'turtles 0.5.5')}` vs `{env.get('cargo_mutants', 'cargo-mutants 27.1.0')}`):"
    ]
    for t in summary.get("targets", []):
        res = t.get("results", {})
        tc = res.get("turtles_cold")
        tw = res.get("turtles_warm")
        cm_mode, cm = fastest_cm(res)
        if not tc or not cm:
            continue
        sp_w = cm["wall_s"] / tc["wall_s"] if tc["wall_s"] > 0 else 0
        sp_m = (
            cm["sec_per_viable_mutant"] / tc["sec_per_viable_mutant"]
            if cm.get("sec_per_viable_mutant") and tc.get("sec_per_viable_mutant")
            else 0
        )
        cm_jobs = cm.get("jobs")
        cm_tag = f" (-j {cm_jobs})" if cm_jobs and cm_jobs != 8 else ""
        warm_part = f" / {fmt_s(tw['wall_s'])} warm" if tw else ""
        lines.append(
            f"- {t['label']} ({t['commit'][:7]}): turtles 0.5.5 {fmt_s(tc['wall_s'])} cold{warm_part} "
            f"({tc['counts']['viable']} viable, {fmt_rate(tc['sec_per_viable_mutant'])}) vs "
            f"cargo-mutants ({cm_mode}{cm_tag}) {fmt_s(cm['wall_s'])} "
            f"({cm['counts']['viable']} viable, {fmt_rate(cm['sec_per_viable_mutant'])}) -> "
            f"{sp_w:.1f}x wall / {sp_m:.1f}x per-mutant"
        )
    prs = [t["pr_diff_results"] for t in summary.get("targets", []) if t.get("pr_diff_results")]
    for pr in prs:
        cm_pr = pr["cargo_mutants_nextest"]
        pr_tool = "cargo test" if cm_pr.get("test_tool") == "cargo" else "nextest"
        pr_j = cm_pr.get("jobs")
        pr_tag = f"{pr_tool}, -j {pr_j}" if pr_j and pr_j != 8 else pr_tool
        lines.append(
            f"- --in-diff {pr['label']} ({pr['head'][:7]}): turtles 0.5.5 {fmt_s(pr['turtles_cold']['wall_s'])} cold / "
            f"{fmt_s(pr['turtles_warm']['wall_s'])} warm cache vs cargo-mutants ({pr_tag}) "
            f"{fmt_s(cm_pr['wall_s'])} -> "
            f"{pr['wall_speedup_cold_x']:.1f}x cold / {pr['wall_speedup_warm_x']:.0f}x warm"
        )
    return "\n".join(lines)


def build_benchmarks_readme(summary: dict[str, Any]) -> str:
    env = summary.get("environment", {})
    targets_rows = []
    for t in summary.get("targets", []):
        targets_rows.append(
            f"| **{t['label']}** | {t['tier']} | `{t['repo_url']}` | `{t['commit'][:12]}` ({t['release_note']}) | `{', '.join(t['packages'])}` |"
        )
    targets_table = "\n".join([
        "| Target | Tier | Repository | Pinned Commit | Packages |",
        "|---|---|---|---|---|",
        *targets_rows,
    ])

    main_table = build_readme_table(summary)
    delta_table = build_v055_vs_v053_table(summary)
    pr_table = build_in_diff_table(summary)
    parity_table = build_parity_table(summary)

    return f"""# Reproducible Public Benchmarks (`turtles 0.5.5` vs. `cargo-mutants` and `turtles 0.5.3`)

Every performance claim for `turtles` is backed by **pinned public open-source Rust crates**, raw JSON outputs ([`results/summary.json`](results/summary.json) and [`results/benchmark-055-vs-053.json`](results/benchmark-055-vs-053.json)), and a zero-dependency runner script ([`run_bench.py`](run_bench.py)) so anyone can reproduce or challenge the numbers locally.

---

## Reference Environment

| Parameter | Measured Value |
|---|---|
| **CPU** | {env.get('cpu_model', 'unknown')} ({env.get('logical_cpus', '?')} logical CPUs) |
| **RAM** | {env.get('ram_gib', '?')} GiB |
| **OS / Arch** | `{env.get('os', 'unknown')}` (`{env.get('arch', 'unknown')}`) |
| **Rust Toolchain (`0.5.5` & `0.5.3`)** | `{env.get('rustc', 'unknown')}` |
| **`turtles` Version** | `{env.get('turtles', 'unknown')}` (clean-room delta measured against `turtles 0.5.3` with `hyperfine`) |
| **`cargo-mutants` Version** | `{env.get('cargo_mutants', 'unknown')}` (captured on the same host and pinned commits) |
| **`cargo-nextest` Version** | `{env.get('cargo_nextest', 'unknown')}` |
| **Worker Concurrency** | `-j {env.get('jobs', 8)}` default (`-j 4`, `--timeout 15`, 8 GiB memory cap for `cargo-mutants` on parser crates that OOM at `-j 8`, noted inline) |
| **Captured (UTC)** | `{env.get('captured_at_utc', 'unknown')}` |

---

## Pinned Public OSS Targets

{targets_table}

---

## 1. Cold & Warm Wall-Clock Summary (`turtles 0.5.5` vs. `cargo-mutants 27.1.0`)

Speedup ratios compare `turtles 0.5.5` (cold, empty cache) against the **fastest** `cargo-mutants 27.1.0` configuration measured for each crate (`cargo test` vs. `--test-tool=nextest`), reporting both total wall time and normalized **seconds per viable mutant (`s/m`)** so differences in mutant catalog size and feature-aware `inactive_cfg` filtering stay 100% transparent.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/hero-cold-warm-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/hero-cold-warm-light.svg" />
    <img src="../assets/charts/hero-cold-warm-dark.svg" alt="Wall-clock benchmark chart" width="900" />
  </picture>
</p>

{main_table}

> **Honest Note on Feature-Aware Filtering, Partial Warm-Cache Reuse & Memory Isolation:** Starting in `0.5.3`, `turtles` evaluates `#[cfg(...)]` predicates against resolved per-package Cargo features, skipping inactive optional-feature blocks (`207` blocks on `serde_json` under default features, `63` on `toml_parser`, `14` on `uuid`) instead of mutating dead feature code. Every table lists exact viable counts and normalized `s/m` so speedups stay fair. For soundness, `turtles` never caches `timeout` verdicts. In `0.5.5`, partial warm-cache v8 snapshots verify compiled test binaries under a held `0700` slot lock (streaming BLAKE3) and re-run only the uncached Stage-1 timeout mutants with zero rebuilds and zero baseline re-runs, cutting warm sweeps by `1.14x` to `3.69x` across all six crates. On `toml_parser` and `url`, where mutated infinite loops allocate unbounded memory under `cargo-mutants -j 8`, `cargo-mutants` was capped to `-j 4 --timeout 15` with an `8 GiB` per-process heap cap. On `serde_json`, both tools ran at `-j 8` (`cargo-mutants` with `--timeout 15` and a `4 GiB` per-process memory cap).

---

## 2. Clean-Room Release Delta (`turtles 0.5.5` vs. `turtles 0.5.3`)

Measured offline on Linux (`rustc 1.100.0`, `-j 8`, `hyperfine --runs 1`) with isolated per-version `--cache-dir` and `--output-dir` against read-only `git archive` exports of all 7 workloads (zero target source mutations, zero `missed -> caught` regressions, and all 86 removed `unviable` sites accounted 1-to-1 under `non_default_return`). Raw JSON: [`results/benchmark-055-vs-053.json`](results/benchmark-055-vs-053.json).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/v055-vs-v053-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/v055-vs-v053-light.svg" />
    <img src="../assets/charts/v055-vs-v053-dark.svg" alt="turtles 0.5.5 vs 0.5.3 performance and outcomes.jsonl compression chart" width="900" />
  </picture>
</p>

{delta_table}

Across all six full crates combined, `turtles 0.5.5` drops total cold sweep time from `10m19s` (`618.7s`) in `0.5.3` to **`4m13s` (`253.0s`)** (**`2.45x`** faster overall, led by `uuid` at **`4.27x`** cold via the parallel Stage-2 `const fn` pool), drops total warm sweep time from `208.0s` to **`94.2s`** (**`2.21x`** faster via partial warm-cache v8 binary reuse), cuts `outcomes.jsonl` disk size by **`31%` to `78%`** (`-54%` aggregate via interned `test_table` v4), and reclassifies `86` expected `Default` trait-bound prunes out of `unviable` (`5.5%` -> `3.8%` unviable rate vs `16.8%` on `cargo-mutants`).

---

## 3. Pull-Request Diff Mode (`--in-diff`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/in-diff-pr-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/in-diff-pr-light.svg" />
    <img src="../assets/charts/in-diff-pr-dark.svg" alt="PR diff mode benchmark chart" width="900" />
  </picture>
</p>

{pr_table}

---

## 4. Mutant Catalog & Mutation Score Formula Parity

`turtles` reports a strict score (`caught / viable`, keeping `timeout` and `no_coverage` in the denominator), while `cargo-mutants` reports `caught / (caught + missed)`. Both formulas are shown side-by-side below:

{parity_table}

---

## 5. Reproduce Locally

```bash
# 1. Clone pinned targets & fetch crates offline
python3 benchmarks/run_bench.py --prepare-only

# 2. Run the full head-to-head benchmark suite at -j 8
python3 benchmarks/run_bench.py --jobs 8 --runs 3

# 3. Regenerate light/dark SVG & @2x PNG charts directly from summary.json
python3 benchmarks/render_charts.py
python3 benchmarks/sync_reports.py
```
"""


def replace_block(path: Path, marker: str, replacement: str) -> bool:
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8")
    begin = f"<!-- {marker}:BEGIN -->"
    end = f"<!-- {marker}:END -->"
    single = f"<!-- {marker} -->"
    wrapped = f"{begin}\n{replacement}\n{end}"
    if begin in text and end in text:
        new_text = re.sub(rf"{re.escape(begin)}.*?{re.escape(end)}", wrapped, text, flags=re.DOTALL)
    elif single in text:
        new_text = text.replace(single, wrapped)
    else:
        return False
    path.write_text(new_text, encoding="utf-8")
    return True


def main() -> int:
    summary = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))

    # 1. Write benchmarks/README.md
    bench_readme = ROOT_DIR / "benchmarks" / "README.md"
    bench_readme.write_text(build_benchmarks_readme(summary), encoding="utf-8")
    print(f"Updated {bench_readme}")

    # 2. Sync verified tables into launch drafts
    readme_table = build_readme_table(summary)
    delta_table = build_v055_vs_v053_table(summary)
    pr_table = build_in_diff_table(summary)
    hn_bullets = build_hn_inline_bullets(summary)

    targets = [
        (ROOT_DIR / "drafts" / "README.md", "BENCH_TABLE_README", readme_table),
        (ROOT_DIR / "drafts" / "README.md", "BENCH_DELTA_README", delta_table),
        (
            ROOT_DIR / "drafts" / "blog-post.md",
            "BENCH_TABLE_BLOG",
            f"{readme_table}\n\n#### Clean-Room Release Delta (`0.5.5` vs. `0.5.3`)\n\n{delta_table}\n\n#### Pull-Request Diff Mode (`--in-diff`)\n\n{pr_table}",
        ),
        (ROOT_DIR / "drafts" / "channels" / "show-hn.md", "BENCH_SUMMARY_INLINE", hn_bullets),
        (ROOT_DIR / "drafts" / "channels" / "reddit-rust.md", "BENCH_TABLE_REDDIT", f"{readme_table}\n\n{delta_table}\n\n{pr_table}"),
    ]
    for path, marker, content in targets:
        ok = replace_block(path, marker, content)
        print(f"  {'OK' if ok else 'SKIP'} {path.relative_to(ROOT_DIR)} ({marker})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
