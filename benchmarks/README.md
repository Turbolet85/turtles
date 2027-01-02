# Reproducible Public Benchmarks (`turtles 0.5.5` vs. `cargo-mutants` and `turtles 0.5.3`)

Every performance claim for `turtles` is backed by **pinned public open-source Rust crates**, raw JSON outputs ([`results/summary.json`](results/summary.json) and [`results/benchmark-055-vs-053.json`](results/benchmark-055-vs-053.json)), and a zero-dependency runner script ([`run_bench.py`](run_bench.py)) so anyone can reproduce or challenge the numbers locally.

---

## Reference Environment

| Parameter | Measured Value |
|---|---|
| **CPU** | AMD Ryzen 9 5950X 16-Core Processor (32 logical CPUs) |
| **RAM** | 62.7 GiB |
| **OS / Arch** | `Linux-7.3.6-17-omarchy-x86_64-with-glibc2.44` (`x86_64`) |
| **Rust Toolchain (`0.5.5` & `0.5.3`)** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| **`turtles` Version** | `turtles 0.5.5` (clean-room delta measured against `turtles 0.5.3` with `hyperfine`) |
| **`cargo-mutants` Version** | `cargo-mutants 27.1.0` (captured on the same host and pinned commits) |
| **`cargo-nextest` Version** | `cargo-nextest 0.9.146 (8af696ddc 2026-09-21)` |
| **Worker Concurrency** | `-j 8` default (`-j 4`, `--timeout 15`, 8 GiB memory cap for `cargo-mutants` on parser crates that OOM at `-j 8`, noted inline) |
| **Captured (UTC)** | `2027-01-02T03:51:00+00:00` |

---

## Pinned Public OSS Targets

| Target | Tier | Repository | Pinned Commit | Packages |
|---|---|---|---|---|
| **semver** | Small Library | `https://github.com/dtolnay/semver.git` | `280ebcb6edac` (v1.0.28+) | `semver` |
| **csv-core** | Medium Parser | `https://github.com/BurntSushi/rust-csv.git` | `05612e87e6e9` (v1.4.0 / csv-core 0.1.13) | `csv-core` |
| **uuid** | Core Ecosystem Library | `https://github.com/uuid-rs/uuid.git` | `a6f3723917bc` (v1.29.3+) | `uuid` |
| **toml_parser** | Multi-Crate Workspace | `https://github.com/toml-rs/toml.git` | `bb7cf00b39c7` (toml v1.2.3 / toml_parser v1.1.7) | `toml_parser` |
| **url** | Large Ecosystem Crate | `https://github.com/servo/rust-url.git` | `e1b0e9c60101` (v2.5.9+) | `url` |
| **serde_json** | Complex Generic Parser | `https://github.com/serde-rs/json.git` | `bbb495a07e53` (v1.0.156) | `serde_json` |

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

| Crate (Tier) | `turtles 0.5.5` Cold (Wall · Viable · s/m) | `turtles 0.5.5` Warm v8 Cache | `cargo-mutants` Fastest (Wall · Viable · s/m) | Cold Speedup (Wall · Per-Mutant) |
|---|---|---|---|---|
| **semver** (Small Library) | **18.9s** · 380m · `0.050s/m` | **7.58s** (376 hit, 4 uncached timeout) | 99.7s (cargo test) · 333m · `0.299s/m` | **5.28x** wall · **6.03x** /mutant |
| **csv-core** (Medium Parser) | **13.0s** · 434m · `0.030s/m` | **7.51s** (431 hit, 3 uncached timeout) | 57.5s (cargo test) · 305m · `0.189s/m` | **4.41x** wall · **6.27x** /mutant |
| **uuid** (Core Ecosystem Library) | **110.6s** · 773m · `0.143s/m` | **29.0s** (759 hit, 14 uncached timeout) | 1021.0s (cargo test) · 870m · `1.173s/m` | **9.24x** wall · **8.21x** /mutant |
| **toml_parser** (Multi-Crate Workspace) | **34.1s** · 629m · `0.054s/m` | **25.9s** (605 hit, 24 uncached timeout) | 128.9s (cargo test, -j 4) · 555m · `0.232s/m` | **3.78x** wall · **4.28x** /mutant |
| **url** (Large Ecosystem Crate) | **32.4s** · 1273m · `0.025s/m` | **7.89s** (1266 hit, 7 uncached timeout) | 526.8s (cargo test, -j 4) · 1013m · `0.520s/m` | **16.24x** wall · **20.39x** /mutant |
| **serde_json** (Complex Generic Parser) | **43.9s** · 1209m · `0.036s/m` | **16.3s** (1203 hit, 6 uncached timeout) | 1713.2s (cargo test) · 2422m · `0.707s/m` | **38.98x** wall · **19.43x** /mutant |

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

| Workload | Cold `0.5.3` -> `0.5.5` | Warm `0.5.3` -> `0.5.5` | `unviable` -> `non_default_return` | `outcomes.jsonl` v3 -> v4 |
|---|---:|---:|---:|---:|
| **semver** (`@280ebcb`) | `14.0s` -> `18.9s` (`0.74x`) | `12.6s` -> `7.58s` (**`1.66x`**) | `14` -> `7` (`+7` skip) | `414 KB` -> `249 KB` (`-40%`) |
| **csv-core** (`@05612e8`) | `16.1s` -> `13.0s` (**`1.23x`**) | `12.0s` -> `7.51s` (**`1.60x`**) | `30` -> `30` (`+0` skip) | `1,504 KB` -> `351 KB` (`-77%`) |
| **uuid** (`@a6f3723`) | `471.6s` -> `110.6s` (**`4.27x`**) | `107.0s` -> `29.0s` (**`3.69x`**) | `12` -> `6` (`+6` skip) | `1,183 KB` -> `534 KB` (`-55%`) |
| **toml_parser** (`@bb7cf00`) | `32.6s` -> `34.1s` (`0.96x`) | `29.6s` -> `25.9s` (**`1.14x`**) | `50` -> `40` (`+10` skip) | `1,509 KB` -> `506 KB` (`-67%`) |
| **url** (`@e1b0e9c`) | `30.0s` -> `32.4s` (`0.93x`) | `19.4s` -> `7.89s` (**`2.45x`**) | `67` -> `45` (`+22` skip) | `1,262 KB` -> `868 KB` (`-31%`) |
| **serde_json** (`@bbb495a`) | `54.4s` -> `43.9s` (**`1.24x`**) | `27.4s` -> `16.3s` (**`1.68x`**) | `101` -> `60` (`+41` skip) | `1,563 KB` -> `881 KB` (`-44%`) |
| **toml --in-diff** (`no -p, 59f68fa`) | `11.5s` -> `10.6s` (**`1.09x`**) | `0.150s` -> `0.112s` (**`1.33x`**) | `1` -> `1` (`+0` skip) | `264 KB` -> `57 KB` (`-78%`) |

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

| Upstream PR Diff | `turtles 0.5.5 --in-diff` Cold | `turtles 0.5.5 --in-diff` Warm Cache | `cargo-mutants --in-diff` | Speedup (Cold · Warm) |
|---|---|---|---|---|
| **csv (PR: serde_core)** (`f8e6b07`) | **5.75s** (18m) | **0.089s** (cached) | 42.3s (nextest · 22m) | **7.3x** cold · **475x** warm |
| **uuid (v1.29.2..HEAD)** (`a6f3723`) | **32.9s** (20m) | **0.073s** (cached) | 68.5s (nextest · 56m) | **2.1x** cold · **938x** warm |
| **toml_parser (PR #1266)** (`59f68fa`) | **3.18s** (21m) | **0.140s** (cached) | 15.0s (nextest, -j 4 · 21m) | **4.7x** cold · **107x** warm |
| **url (PR #1161)** (`33b9b89`) | **6.30s** (9m) | **0.075s** (cached) | 14.4s (cargo test, -j 4 · 7m) | **2.3x** cold · **193x** warm |

---

## 4. Mutant Catalog & Mutation Score Formula Parity

`turtles` reports a strict score (`caught / viable`, keeping `timeout` and `no_coverage` in the denominator), while `cargo-mutants` reports `caught / (caught + missed)`. Both formulas are shown side-by-side below:

| Crate | Tool / Mode | Viable | Unviable | `non_default_return` | Caught | Missed | Timeout | `no_coverage` | `caught/viable` | `caught/(caught+missed)` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **semver** | `turtles 0.5.5` (cold) | 380 | 7 | 7 | 332 | 26 | 4 | 18 | 87.4% | 92.7% |
| **semver** | `cargo-mutants` (cargo test) | 333 | 32 | - | 267 | 61 | 5 | 0 | 80.2% | 81.4% |
| **semver** | `cargo-mutants` (nextest) | 333 | 32 | - | 264 | 62 | 7 | 0 | 79.3% | 81.0% |
| **csv-core** | `turtles 0.5.5` (cold) | 434 | 30 | 0 | 322 | 86 | 3 | 23 | 74.2% | 78.9% |
| **csv-core** | `cargo-mutants` (cargo test) | 305 | 96 | - | 227 | 73 | 5 | 0 | 74.4% | 75.7% |
| **csv-core** | `cargo-mutants` (nextest) | 305 | 96 | - | 227 | 73 | 5 | 0 | 74.4% | 75.7% |
| **uuid** | `turtles 0.5.5` (cold) | 773 | 6 | 6 | 321 | 115 | 14 | 323 | 41.5% | 73.6% |
| **uuid** | `cargo-mutants` (cargo test) | 870 | 197 | - | 297 | 559 | 14 | 0 | 34.1% | 34.7% |
| **toml_parser** | `turtles 0.5.5` (cold) | 629 | 40 | 10 | 400 | 48 | 24 | 157 | 63.6% | 89.3% |
| **toml_parser** | `cargo-mutants` (cargo test) | 555 | 48 | - | 332 | 222 | 1 | 0 | 59.8% | 59.9% |
| **url** | `turtles 0.5.5` (cold) | 1273 | 45 | 22 | 812 | 166 | 7 | 288 | 63.8% | 83.0% |
| **url** | `cargo-mutants` (cargo test) | 1013 | 315 | - | 837 | 168 | 8 | 0 | 82.6% | 83.3% |
| **serde_json** | `turtles 0.5.5` (cold) | 1209 | 60 | 41 | 868 | 69 | 6 | 266 | 71.8% | 92.6% |
| **serde_json** | `cargo-mutants` (cargo test) | 2422 | 425 | - | 1550 | 857 | 15 | 0 | 64.0% | 64.4% |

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
