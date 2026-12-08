# Reproducible Public Benchmarks (`turtles` vs. `cargo-mutants`)

Every performance claim for `turtles` is backed by **pinned public open-source Rust crates**, raw JSON outputs ([`results/summary.json`](results/summary.json)), and a zero-dependency runner script ([`run_bench.py`](run_bench.py)) so anyone can reproduce or challenge the numbers locally.

---

## Reference Environment

| Parameter | Measured Value |
|---|---|
| **CPU** | AMD Ryzen 9 5950X 16-Core Processor (32 logical CPUs) |
| **RAM** | 62.7 GiB |
| **OS / Arch** | `Linux-7.3.6-11-omarchy-x86_64-with-glibc2.44` (`x86_64`) |
| **Rust Toolchain** | `rustc 1.99.0 (b940084d7 2026-09-28)` / `cargo 1.99.0 (5f94df478 2026-08-27)` |
| **`turtles` Version** | `turtles 0.3.0` |
| **`cargo-mutants` Version** | `cargo-mutants 27.1.0` |
| **`cargo-nextest` Version** | `cargo-nextest 0.9.146 (8af696ddc 2026-09-21)` |
| **Worker Concurrency** | `-j 8` default (`-j 4`, `--timeout 15`, 8 GiB memory cap for `cargo-mutants` on parser crates that OOM at `-j 8`, noted inline) |
| **Captured (UTC)** | `2026-12-07T20:02:09.970184+00:00` |

---

## Pinned Public OSS Targets

| Target | Tier | Repository | Pinned Commit | Packages |
|---|---|---|---|---|
| **semver** | Small Library | `https://github.com/dtolnay/semver.git` | `280ebcb6edac` (v1.0.28+) | `semver` |
| **csv-core** | Medium Parser | `https://github.com/BurntSushi/rust-csv.git` | `05612e87e6e9` (v1.4.0 / csv-core 0.1.13) | `csv-core` |
| **uuid** | Core Ecosystem Library | `https://github.com/uuid-rs/uuid.git` | `a6f3723917bc` (v1.29.3+) | `uuid` |
| **toml_parser** | Multi-Crate Workspace | `https://github.com/toml-rs/toml.git` | `bb7cf00b39c7` (toml v1.2.3 / toml_parser v1.1.7) | `toml_parser` |
| **url** | Large Ecosystem Crate | `https://github.com/servo/rust-url.git` | `e1b0e9c60101` (v2.5.9+) | `url` |

---

## 1. Cold & Warm Wall-Clock Summary

Speedup ratios compare `turtles` (cold, empty cache) against the **fastest** `cargo-mutants` configuration measured for each crate (`cargo test` vs. `--test-tool=nextest`), reporting both total wall time and normalized **seconds per viable mutant (`s/m`)** so differences in mutant catalog size stay 100% transparent.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/hero-cold-warm-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/hero-cold-warm-light.svg" />
    <img src="../assets/charts/hero-cold-warm-dark.svg" alt="Wall-clock benchmark chart" width="900" />
  </picture>
</p>

| Crate (Tier) | `turtles` Cold (Wall · Viable · s/m) | `turtles` Warm Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |
|---|---|---|---|---|
| **semver** (Small Library) | **18.0s** · 251m · `0.072s/m` | 17.2s (246 hit, 5 uncached timeout) | 99.7s (cargo test) · 333m · `0.299s/m` | **5.54×** wall · **4.18×** /mutant |
| **csv-core** (Medium Parser) | **15.3s** · 316m · `0.048s/m` | 12.0s (313 hit, 3 uncached timeout) | 57.5s (cargo test) · 305m · `0.189s/m` | **3.76×** wall · **3.90×** /mutant |
| **uuid** (Core Ecosystem Library) | **12.2s** · 185m · `0.066s/m` | **0.093s** (100% cache hit) | 1021.0s (cargo test) · 870m · `1.173s/m` | **83.97×** wall · **17.86×** /mutant |
| **toml_parser** (Multi-Crate Workspace) | **15.1s** · 291m · `0.052s/m` | 14.4s (285 hit, 6 uncached timeout) | 128.9s (cargo test, -j 4) · 555m · `0.232s/m` | **8.55×** wall · **4.48×** /mutant |
| **url** (Large Ecosystem Crate) | **17.9s** · 723m · `0.025s/m` | 16.1s (719 hit, 4 uncached timeout) | 526.8s (cargo test, -j 4) · 1013m · `0.520s/m` | **29.42×** wall · **20.97×** /mutant |

> **Honest Note on Warm Cache, Uncached Timeouts & Memory Isolation:** `turtles` refuses to cache `timeout` verdicts for soundness. On crates with zero timeouts (such as `uuid` and all PR `--in-diff` runs), a warm re-run hits 100% cache and finishes in **<0.3s** with zero compilation. On crates containing genuine infinite-loop mutations (`semver`, `csv-core`, `toml_parser`, `url`), those few uncached timeout sites are deliberately re-evaluated on subsequent runs rather than trusting a cached timeout. On parser crates where mutated infinite loops allocate unbounded memory under `cargo-mutants -j 8`, `cargo-mutants` was capped to `-j 4 --timeout 15` with per-process heap isolation (`8 GiB` budget) and labeled explicitly in every table and chart.

---

## 2. Compile / Build vs. Test Execution Breakdown

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/compile-vs-exec-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/compile-vs-exec-light.svg" />
    <img src="../assets/charts/compile-vs-exec-dark.svg" alt="Compile vs execution stacked chart" width="900" />
  </picture>
</p>

---

## 3. Pull-Request Diff Mode (`--in-diff`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/charts/in-diff-pr-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../assets/charts/in-diff-pr-light.svg" />
    <img src="../assets/charts/in-diff-pr-dark.svg" alt="PR diff mode benchmark chart" width="900" />
  </picture>
</p>

| Upstream PR Diff | `turtles --in-diff` Cold | `turtles --in-diff` Warm Cache | `cargo-mutants --in-diff` | Speedup (Cold · Warm) |
|---|---|---|---|---|
| **csv (PR: serde_core)** (`f8e6b07`) | **5.24s** (4m) | **0.114s** (cached) | 42.3s (nextest · 22m) | **8.1×** cold · **371×** warm |
| **uuid (v1.29.2..HEAD)** (`a6f3723`) | **11.9s** (10m) | **0.086s** (cached) | 68.5s (nextest · 56m) | **5.8×** cold · **796×** warm |
| **toml_parser (PR #1266)** (`59f68fa`) | **3.46s** (9m) | **0.288s** (cached) | 15.0s (nextest, -j 4 · 21m) | **4.3×** cold · **52×** warm |
| **url (PR #1161)** (`33b9b89`) | **6.18s** (7m) | **0.090s** (cached) | 14.4s (cargo test, -j 4 · 7m) | **2.3×** cold · **160×** warm |

---

## 4. Mutant Catalog & Mutation Score Formula Parity

`turtles` reports a strict score (`caught / viable`, keeping `timeout` and `no_coverage` in the denominator), while `cargo-mutants` reports `caught / (caught + missed)`. Both formulas are shown side-by-side below:

| Crate | Tool / Mode | Viable | Unviable | Caught | Missed | Timeout | `no_coverage` | `caught/viable` | `caught/(caught+missed)` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **semver** | `turtles` (cold) | 251 | 0 | 214 | 22 | 5 | 10 | 85.3% | 90.7% |
| **semver** | `cargo-mutants` (cargo test) | 333 | 32 | 267 | 61 | 5 | 0 | 80.2% | 81.4% |
| **semver** | `cargo-mutants` (nextest) | 333 | 32 | 264 | 62 | 7 | 0 | 79.3% | 81.0% |
| **csv-core** | `turtles` (cold) | 316 | 0 | 221 | 80 | 3 | 12 | 69.9% | 73.4% |
| **csv-core** | `cargo-mutants` (cargo test) | 305 | 96 | 227 | 73 | 5 | 0 | 74.4% | 75.7% |
| **csv-core** | `cargo-mutants` (nextest) | 305 | 96 | 227 | 73 | 5 | 0 | 74.4% | 75.7% |
| **uuid** | `turtles` (cold) | 185 | 0 | 79 | 15 | 0 | 91 | 42.7% | 84.0% |
| **uuid** | `cargo-mutants` (cargo test) | 870 | 197 | 297 | 559 | 14 | 0 | 34.1% | 34.7% |
| **toml_parser** | `turtles` (cold) | 291 | 4 | 169 | 27 | 6 | 89 | 58.1% | 86.2% |
| **toml_parser** | `cargo-mutants` (cargo test) | 555 | 48 | 332 | 222 | 1 | 0 | 59.8% | 59.9% |
| **url** | `turtles` (cold) | 723 | 0 | 431 | 111 | 4 | 177 | 59.6% | 79.5% |
| **url** | `cargo-mutants` (cargo test) | 1013 | 315 | 837 | 168 | 8 | 0 | 82.6% | 83.3% |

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
