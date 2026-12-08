#!/usr/bin/env python3
"""Reproducible public benchmark harness: turtles vs. cargo-mutants.

Runs pinned public open-source Rust crates/workspaces under identical worker
concurrency (-j) and captures:
  - Cold full sweep wall-clock time (turtles vs cargo-mutants default & nextest)
  - Warm BLAKE3 verdict cache re-run time (turtles)
  - Compile/build vs. test-execution time breakdown
  - Pull-request diff mode (--in-diff) turnaround time
  - Peak RSS memory, viable/unviable mutant counts, s/viable-mutant, and both
    mutation-score formulas (caught/viable and caught/(caught+missed)).

Zero external Python dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_TARGETS_FILE = BENCH_DIR / "targets.json"
DEFAULT_REPOS_DIR = ROOT_DIR / ".bench-repos"
DEFAULT_RESULTS_DIR = BENCH_DIR / "results"


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    stdin_bytes: bytes | None = None,
    check: bool = True,
    capture: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    merged_env = os.environ.copy()
    merged_env["CARGO_TERM_COLOR"] = "never"
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=stdin_bytes,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        check=check,
        env=merged_env,
    )


def first_line(cmd: list[str]) -> str:
    try:
        res = run_cmd(cmd, check=False)
        text = res.stdout.decode("utf-8", errors="replace").strip()
        if not text:
            text = res.stderr.decode("utf-8", errors="replace").strip()
        return text.splitlines()[0] if text else "unavailable"
    except FileNotFoundError:
        return "not-installed"


def detect_cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def detect_ram_gib() -> float | None:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return round(kib / (1024.0 * 1024.0), 1)
    except OSError:
        pass
    return None


def collect_environment(jobs: int) -> dict[str, Any]:
    return {
        "captured_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpu_model": detect_cpu_model(),
        "logical_cpus": os.cpu_count(),
        "ram_gib": detect_ram_gib(),
        "jobs": jobs,
        "rustc": first_line(["rustc", "--version"]),
        "cargo": first_line(["cargo", "--version"]),
        "turtles": first_line(["turtles", "--version"]),
        "cargo_mutants": first_line(["cargo", "mutants", "--version"]),
        "cargo_nextest": first_line(["cargo", "nextest", "--version"]),
    }


def parse_max_rss_mib(time_stderr: str) -> float | None:
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", time_stderr)
    if not m:
        return None
    return round(int(m.group(1)) / 1024.0, 1)


def run_timed(
    cmd: list[str],
    *,
    cwd: Path,
    stdin_bytes: bytes | None = None,
    allowed_exit_codes: tuple[int, ...] = (0, 2, 3),
) -> tuple[float, float | None, int, str, str]:
    time_bin = shutil.which("/usr/bin/time") or shutil.which("time")
    use_gnu_time = bool(time_bin and time_bin == "/usr/bin/time")
    wrapped = [time_bin, "-v", *cmd] if use_gnu_time else cmd

    t0 = time.monotonic()
    proc = run_cmd(wrapped, cwd=cwd, stdin_bytes=stdin_bytes, check=False)
    wall_s = time.monotonic() - t0

    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    rss_mib = parse_max_rss_mib(stderr) if use_gnu_time else None

    if proc.returncode not in allowed_exit_codes:
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{stdout[-1500:]}\nSTDERR:\n{stderr[-1500:]}"
        )
    return round(wall_s, 3), rss_mib, proc.returncode, stdout, stderr


def ensure_repo(target: dict[str, Any], repos_dir: Path, prepare_fetch: bool = True) -> Path:
    repos_dir.mkdir(parents=True, exist_ok=True)
    # Match existing clone dir name if already cloned (e.g., csv for csv-core, toml for toml-workspace)
    repo_slug = target["repo_url"].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    candidates = [
        repos_dir / target["id"],
        repos_dir / repo_slug,
        repos_dir / repo_slug.removeprefix("rust-"),
    ]
    if target["id"] == "serde_json":
        candidates.insert(0, repos_dir / "serde_json")
    repo_dir = next((p for p in candidates if (p / ".git").exists()), candidates[0])

    if not (repo_dir / ".git").exists():
        print(f"[prepare] Cloning {target['repo_url']} -> {repo_dir}")
        run_cmd(["git", "clone", "--depth", "80", target["repo_url"], str(repo_dir)], capture=False)

    head = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_dir).stdout.decode().strip()
    if head != target["commit"]:
        print(f"[prepare] Checking out pinned commit {target['commit'][:12]} in {repo_dir.name}")
        run_cmd(["git", "checkout", "--quiet", target["commit"]], cwd=repo_dir)

    if prepare_fetch:
        run_cmd(["cargo", "fetch"], cwd=repo_dir)
    return repo_dir


def clean_turtles_artifacts(repo_dir: Path, rel_paths: list[str]) -> None:
    for rel in rel_paths:
        p = repo_dir / rel
        if p.exists():
            shutil.rmtree(p, ignore_errors=True)


def parse_turtles_run(
    wall_s: float,
    rss_mib: float | None,
    stdout_text: str,
    report_path: Path,
) -> dict[str, Any]:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    verdicts = report.get("verdicts", {})
    caught = int(verdicts.get("caught", 0))
    missed = int(verdicts.get("missed", 0))
    timeout = int(verdicts.get("timeout", 0))
    no_cov = int(verdicts.get("no_coverage", 0))
    unviable = int(verdicts.get("unviable", 0))
    equivalent = int(verdicts.get("equivalent", 0))
    declined = int(verdicts.get("declined", 0))
    total = int(report.get("total", caught + missed + timeout + no_cov + unviable + equivalent + declined))
    viable = caught + missed + timeout + no_cov

    baseline_ms = int(report.get("baseline", {}).get("duration_ms", 0))
    tests_total = int(report.get("baseline", {}).get("tests_total", 0))

    build_ms: int | None = None
    prune_rounds: int | None = None
    cache_hits: int | None = None
    cache_misses: int | None = None
    try:
        summary_json = json.loads(stdout_text)
        if isinstance(summary_json, dict):
            build_obj = summary_json.get("build", {})
            if isinstance(build_obj, dict):
                if "duration_ms" in build_obj:
                    build_ms = int(build_obj["duration_ms"])
                if "prune_rounds" in build_obj:
                    prune_rounds = int(build_obj["prune_rounds"])
            cache_obj = summary_json.get("cache", {})
            if isinstance(cache_obj, dict):
                if "hits" in cache_obj:
                    cache_hits = int(cache_obj["hits"])
                if "misses" in cache_obj:
                    cache_misses = int(cache_obj["misses"])
            # Top-level fallback keys if schema emits flat summary fields
            if build_ms is None and "build_duration_ms" in summary_json:
                build_ms = int(summary_json["build_duration_ms"])
            if prune_rounds is None and "prune_rounds" in summary_json:
                prune_rounds = int(summary_json["prune_rounds"])
            if cache_hits is None and "cache_hits" in summary_json:
                cache_hits = int(summary_json["cache_hits"])
            if cache_misses is None and "cache_misses" in summary_json:
                cache_misses = int(summary_json["cache_misses"])
    except json.JSONDecodeError:
        m_build = re.search(r"build:\s*prune_rounds=(\d+)\s+duration_ms=(\d+)", stdout_text)
        if m_build:
            prune_rounds = int(m_build.group(1))
            build_ms = int(m_build.group(2))
        m_cache = re.search(r"cache:\s*hits=(\d+)\s+misses=(\d+)", stdout_text)
        if m_cache:
            cache_hits = int(m_cache.group(1))
            cache_misses = int(m_cache.group(2))

    build_s = round(build_ms / 1000.0, 3) if build_ms is not None else 0.0
    baseline_s = round(baseline_ms / 1000.0, 3)
    exec_s = round(max(0.0, wall_s - build_s - baseline_s), 3)

    score_strict = round(caught / viable, 4) if viable > 0 else None
    tested = caught + missed
    score_parity = round(caught / tested, 4) if tested > 0 else None
    sec_per_viable = round(wall_s / viable, 4) if viable > 0 else None

    return {
        "wall_s": wall_s,
        "compile_s": build_s,
        "baseline_s": baseline_s,
        "exec_s": exec_s,
        "peak_rss_mib": rss_mib,
        "tests_total": tests_total,
        "prune_rounds": prune_rounds,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "counts": {
            "total": total,
            "viable": viable,
            "caught": caught,
            "missed": missed,
            "timeout": timeout,
            "no_coverage": no_cov,
            "unviable": unviable,
            "equivalent": equivalent,
            "declined": declined,
        },
        "score_strict_caught_over_viable": score_strict,
        "score_parity_caught_over_caught_plus_missed": score_parity,
        "score_formula": report.get("score_formula"),
        "sec_per_viable_mutant": sec_per_viable,
    }


def parse_cargo_mutants_run(
    wall_s: float,
    rss_mib: float | None,
    outcomes_path: Path,
) -> dict[str, Any]:
    data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    outcomes = data.get("outcomes", [])

    caught = missed = timeout = unviable = 0
    sum_build_phase_s = 0.0
    sum_test_phase_s = 0.0
    baseline_s = 0.0

    for item in outcomes:
        summary = item.get("summary")
        scenario = item.get("scenario")
        is_baseline = scenario == "Baseline" or (isinstance(scenario, dict) and "Baseline" in scenario)

        for pr in item.get("phase_results", []):
            phase = str(pr.get("phase", "")).lower()
            dur = float(pr.get("duration", 0.0))
            if is_baseline:
                baseline_s += dur
            elif phase in ("build", "check"):
                sum_build_phase_s += dur
            elif phase == "test":
                sum_test_phase_s += dur

        if is_baseline:
            continue

        if summary == "CaughtMutant":
            caught += 1
        elif summary == "MissedMutant":
            missed += 1
        elif summary == "Timeout":
            timeout += 1
        elif summary == "Unviable":
            unviable += 1

    viable = caught + missed + timeout
    total = viable + unviable

    non_base_wall = max(0.0, wall_s - min(baseline_s, wall_s))
    phase_total = sum_build_phase_s + sum_test_phase_s
    if phase_total > 0.0:
        compile_share = sum_build_phase_s / phase_total
        compile_wall_s = round(non_base_wall * compile_share, 3)
        exec_wall_s = round(non_base_wall * (1.0 - compile_share), 3)
    else:
        compile_wall_s = 0.0
        exec_wall_s = round(non_base_wall, 3)

    score_strict = round(caught / viable, 4) if viable > 0 else None
    tested = caught + missed
    score_parity = round(caught / tested, 4) if tested > 0 else None
    sec_per_viable = round(wall_s / viable, 4) if viable > 0 else None

    return {
        "wall_s": wall_s,
        "compile_s": compile_wall_s,
        "baseline_s": round(min(baseline_s, wall_s), 3),
        "exec_s": exec_wall_s,
        "raw_phase_cpu_s": {
            "build_and_check_s": round(sum_build_phase_s, 2),
            "test_s": round(sum_test_phase_s, 2),
        },
        "peak_rss_mib": rss_mib,
        "counts": {
            "total": total,
            "viable": viable,
            "caught": caught,
            "missed": missed,
            "timeout": timeout,
            "no_coverage": 0,
            "unviable": unviable,
        },
        "score_strict_caught_over_viable": score_strict,
        "score_parity_caught_over_caught_plus_missed": score_parity,
        "score_formula": "caught / (caught + missed)",
        "sec_per_viable_mutant": sec_per_viable,
    }


def median_run(runs: list[dict[str, Any]]) -> dict[str, Any]:
    if len(runs) == 1:
        out = dict(runs[0])
        out["runs_count"] = 1
        return out
    ordered = sorted(runs, key=lambda r: r["wall_s"])
    med = dict(ordered[len(ordered) // 2])
    med["runs_count"] = len(runs)
    med["wall_s_all"] = [r["wall_s"] for r in runs]
    med["wall_s_median"] = round(statistics.median(r["wall_s"] for r in runs), 3)
    return med


def bench_turtles(
    repo_dir: Path,
    packages: list[str],
    jobs: int,
    *,
    warm_cache: bool,
    diff_bytes: bytes | None = None,
) -> dict[str, Any]:
    cache_rel = ".turtles-bench-cache"
    out_rel = ".turtles-bench-out"
    if not warm_cache:
        clean_turtles_artifacts(repo_dir, [cache_rel, out_rel])
    else:
        clean_turtles_artifacts(repo_dir, [out_rel])

    cmd = ["turtles", "run"]
    for pkg in packages:
        cmd.extend(["-p", pkg])
    cmd.extend([
        "-j", str(jobs),
        "--cache-dir", cache_rel,
        "--output-dir", out_rel,
        "--format", "human",
    ])
    if diff_bytes is not None:
        cmd.extend(["--in-diff", "-"])

    wall_s, rss_mib, _rc, stdout, _stderr = run_timed(
        cmd, cwd=repo_dir, stdin_bytes=diff_bytes, allowed_exit_codes=(0, 2, 3)
    )
    report_path = repo_dir / out_rel / "report.json"
    result = parse_turtles_run(wall_s, rss_mib, stdout, report_path)
    result["jobs"] = jobs
    clean_turtles_artifacts(repo_dir, [out_rel])
    return result


def parse_memory_bytes(spec: str) -> int:
    s = spec.strip().upper()
    mult = 1
    if s.endswith("G") or s.endswith("GIB"):
        mult = 1024 ** 3
        s = s.rstrip("GIB")
    elif s.endswith("M") or s.endswith("MIB"):
        mult = 1024 ** 2
        s = s.rstrip("MIB")
    elif s.endswith("K") or s.endswith("KIB"):
        mult = 1024
        s = s.rstrip("KIB")
    return int(float(s) * mult)


def wrap_memory_isolated(cmd: list[str], memory_max: str | None, jobs: int) -> list[str]:
    """Isolate cargo-mutants against runaway mutated parser allocations.

    Uses per-process RLIMIT_DATA via prlimit (works everywhere on Linux 4.7+,
    including containers/sandboxes) and, when a systemd user bus is active,
    also places the invocation in an isolated systemd-run --user --scope with
    MemoryMax so OOM events can never affect the parent session.
    """
    if not memory_max:
        return cmd
    wrapped = list(cmd)
    prlimit = shutil.which("prlimit")
    if prlimit:
        total_bytes = parse_memory_bytes(memory_max)
        # Cap each child process heap so J parallel workers cannot trigger host OOM.
        per_proc_bytes = max(2 * 1024 ** 3, min(3 * 1024 ** 3, total_bytes // max(1, jobs)))
        wrapped = [prlimit, f"--data={per_proc_bytes}", "--", *wrapped]

    systemd_run = shutil.which("systemd-run")
    if systemd_run and (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or os.environ.get("XDG_RUNTIME_DIR")):
        probe = subprocess.run(
            [systemd_run, "--user", "--scope", "-p", f"MemoryMax={memory_max}", "--", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if probe.returncode == 0:
            wrapped = [systemd_run, "--user", "--scope", "-p", f"MemoryMax={memory_max}", "--", *wrapped]
    return wrapped


def bench_cargo_mutants(
    repo_dir: Path,
    packages: list[str],
    jobs: int,
    *,
    test_tool: str,
    diff_path: Path | None = None,
    timeout_s: int | None = None,
    memory_max: str | None = None,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cm-bench-") as tmp_dir:
        cmd = ["cargo", "mutants"]
        for pkg in packages:
            cmd.extend(["-p", pkg])
        cmd.extend([
            "-j", str(jobs),
            "--no-shuffle",
            "--output", tmp_dir,
        ])
        if test_tool == "nextest":
            cmd.extend(["--test-tool=nextest"])
        if timeout_s is not None:
            cmd.extend(["--timeout", str(timeout_s)])
        if diff_path is not None:
            cmd.extend(["--in-diff", str(diff_path)])

        isolated_cmd = wrap_memory_isolated(cmd, memory_max, jobs)
        wall_s, rss_mib, _rc, _stdout, _stderr = run_timed(
            isolated_cmd, cwd=repo_dir, allowed_exit_codes=(0, 2, 3)
        )
        outcomes_path = Path(tmp_dir) / "mutants.out" / "outcomes.json"
        res = parse_cargo_mutants_run(wall_s, rss_mib, outcomes_path)
        res["jobs"] = jobs
        if timeout_s is not None:
            res["timeout_s"] = timeout_s
        if memory_max is not None:
            res["memory_max"] = memory_max
        return res


def recompute_speedups(entry: dict[str, Any]) -> None:
    res = entry["results"]
    speedups: dict[str, Any] = {}
    t_cold = res.get("turtles_cold")
    t_warm = res.get("turtles_warm")
    for key in ("cargo_mutants_default", "cargo_mutants_nextest"):
        cm = res.get(key)
        if t_cold and cm and t_cold["wall_s"] > 0:
            sp_wall = round(cm["wall_s"] / t_cold["wall_s"], 2)
            sp_per_mut = (
                round(cm["sec_per_viable_mutant"] / t_cold["sec_per_viable_mutant"], 2)
                if cm.get("sec_per_viable_mutant") and t_cold.get("sec_per_viable_mutant")
                else None
            )
            speedups[f"turtles_cold_vs_{key}"] = {
                "wall_speedup_x": sp_wall,
                "per_viable_mutant_speedup_x": sp_per_mut,
            }
        if t_warm and cm and t_warm["wall_s"] > 0:
            speedups[f"turtles_warm_vs_{key}"] = {
                "wall_speedup_x": round(cm["wall_s"] / t_warm["wall_s"], 1),
            }
    entry["speedups"] = speedups


def run_target_suite(
    target: dict[str, Any],
    repo_dir: Path,
    jobs: int,
    runs: int,
    modes: set[str],
    existing_entry: dict[str, Any] | None = None,
    cm_jobs: int | None = None,
    cm_timeout_s: int | None = None,
    cm_memory_max: str | None = None,
    on_checkpoint: Any = None,
) -> dict[str, Any]:
    eff_cm_jobs = cm_jobs if cm_jobs is not None else jobs
    pkgs = target["packages"]
    entry: dict[str, Any] = {
        "id": target["id"],
        "label": target["label"],
        "tier": target["tier"],
        "repo_url": target["repo_url"],
        "commit": target["commit"],
        "release_note": target["release_note"],
        "packages": pkgs,
        "results": dict(existing_entry.get("results", {})) if existing_entry else {},
    }
    if existing_entry and "pr_diff_results" in existing_entry:
        entry["pr_diff_results"] = dict(existing_entry["pr_diff_results"])

    def checkpoint() -> None:
        recompute_speedups(entry)
        if on_checkpoint is not None:
            on_checkpoint(entry)

    try:
        if "turtles-cold" in modes:
            cold_runs = []
            for i in range(runs):
                print(f"  -> turtles (cold, run {i+1}/{runs}) on {target['id']}...")
                cold_runs.append(bench_turtles(repo_dir, pkgs, jobs, warm_cache=False))
            entry["results"]["turtles_cold"] = median_run(cold_runs)
            checkpoint()

        if "turtles-warm" in modes:
            # Ensure cache is populated if cold wasn't run
            if not (repo_dir / ".turtles-bench-cache").exists():
                bench_turtles(repo_dir, pkgs, jobs, warm_cache=False)
            warm_runs = []
            for i in range(runs):
                print(f"  -> turtles (warm cache, run {i+1}/{runs}) on {target['id']}...")
                warm_runs.append(bench_turtles(repo_dir, pkgs, jobs, warm_cache=True))
            entry["results"]["turtles_warm"] = median_run(warm_runs)
            checkpoint()

        if "cm-default" in modes:
            cm_runs = []
            for i in range(runs):
                print(f"  -> cargo-mutants (default cargo test, -j {eff_cm_jobs}, run {i+1}/{runs}) on {target['id']}...")
                cm_runs.append(
                    bench_cargo_mutants(
                        repo_dir, pkgs, eff_cm_jobs, test_tool="cargo", timeout_s=cm_timeout_s, memory_max=cm_memory_max
                    )
                )
            entry["results"]["cargo_mutants_default"] = median_run(cm_runs)
            checkpoint()

        if "cm-nextest" in modes:
            cm_nx_runs = []
            for i in range(runs):
                print(f"  -> cargo-mutants (nextest, -j {eff_cm_jobs}, run {i+1}/{runs}) on {target['id']}...")
                cm_nx_runs.append(
                    bench_cargo_mutants(
                        repo_dir, pkgs, eff_cm_jobs, test_tool="nextest", timeout_s=cm_timeout_s, memory_max=cm_memory_max
                    )
                )
            entry["results"]["cargo_mutants_nextest"] = median_run(cm_nx_runs)
            checkpoint()

        recompute_speedups(entry)

        # Optional PR --in-diff scenario ("in-diff" runs both tools; "turtles-in-diff" preserves existing cargo-mutants)
        pr = target.get("pr_diff")
        if ("in-diff" in modes or "turtles-in-diff" in modes) and pr:
            diff_bytes = run_cmd(
                ["git", "diff", f"{pr['base']}..{pr['head']}"], cwd=repo_dir
            ).stdout
            with tempfile.NamedTemporaryFile(prefix="pr-", suffix=".diff", delete=False) as tf:
                tf.write(diff_bytes)
                diff_path = Path(tf.name)
            try:
                pr_pkgs = pr["packages"]
                prev_pr = entry.get("pr_diff_results") or {}
                cm_tool = pr.get("cm_test_tool", "nextest")
                run_cm_diff = "in-diff" in modes or "cargo_mutants_nextest" not in prev_pr
                print(
                    f"  -> --in-diff PR ({pr['label']}): turtles cold/warm"
                    + (f" vs cargo-mutants ({cm_tool})..." if run_cm_diff else " (preserving cargo-mutants baseline)...")
                )
                t_diff_cold = bench_turtles(repo_dir, pr_pkgs, jobs, warm_cache=False, diff_bytes=diff_bytes)
                t_diff_warm = bench_turtles(repo_dir, pr_pkgs, jobs, warm_cache=True, diff_bytes=diff_bytes)
                if run_cm_diff:
                    cm_diff_nx = bench_cargo_mutants(
                        repo_dir,
                        pr_pkgs,
                        eff_cm_jobs,
                        test_tool=cm_tool,
                        diff_path=diff_path,
                        timeout_s=cm_timeout_s,
                        memory_max=cm_memory_max,
                    )
                    cm_diff_nx["test_tool"] = cm_tool
                else:
                    cm_diff_nx = prev_pr["cargo_mutants_nextest"]
                entry["pr_diff_results"] = {
                    "id": pr["id"],
                    "label": pr["label"],
                    "title": pr["title"],
                    "base": pr["base"],
                    "head": pr["head"],
                    "packages": pr_pkgs,
                    "turtles_cold": t_diff_cold,
                    "turtles_warm": t_diff_warm,
                    "cargo_mutants_nextest": cm_diff_nx,
                    "wall_speedup_cold_x": round(cm_diff_nx["wall_s"] / t_diff_cold["wall_s"], 2)
                    if t_diff_cold["wall_s"] > 0
                    else None,
                    "wall_speedup_warm_x": round(cm_diff_nx["wall_s"] / t_diff_warm["wall_s"], 1)
                    if t_diff_warm["wall_s"] > 0
                    else None,
                }
                checkpoint()
            finally:
                diff_path.unlink(missing_ok=True)
    finally:
        clean_turtles_artifacts(repo_dir, [".turtles-bench-cache", ".turtles-bench-out"])

    return entry


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible turtles vs cargo-mutants benchmarks.")
    parser.add_argument("--targets-file", type=Path, default=DEFAULT_TARGETS_FILE)
    parser.add_argument("--repos-dir", type=Path, default=DEFAULT_REPOS_DIR)
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    parser.add_argument("--targets", type=str, default="", help="Comma-separated target IDs (default: all)")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--cm-jobs", type=int, default=None, help="Optional worker override for cargo-mutants (default: --jobs)")
    parser.add_argument("--cm-timeout", type=int, default=None, help="Optional per-mutant timeout (seconds) for cargo-mutants")
    parser.add_argument("--cm-memory-max", type=str, default="8G", help="Memory cap for cargo-mutants isolation (default: 8G; empty disables)")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument(
        "--modes",
        type=str,
        default="turtles-cold,turtles-warm,cm-default,cm-nextest,in-diff",
        help="Comma-separated modes: turtles-cold,turtles-warm,cm-default,cm-nextest,in-diff,turtles-in-diff",
    )
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--merge-existing", action="store_true", help="Merge updated targets into existing summary.json")
    args = parser.parse_args()

    spec = json.loads(args.targets_file.read_text(encoding="utf-8"))
    selected_ids = {s.strip() for s in args.targets.split(",") if s.strip()}
    targets = [t for t in spec["targets"] if not selected_ids or t["id"] in selected_ids]
    if not targets:
        print("No matching targets selected.", file=sys.stderr)
        return 1

    modes = {m.strip() for m in args.modes.split(",") if m.strip()}
    args.results_dir.mkdir(parents=True, exist_ok=True)
    env_info = collect_environment(args.jobs)
    (args.results_dir / "env.json").write_text(json.dumps(env_info, indent=2) + "\n", encoding="utf-8")

    summary_path = args.results_dir / "summary.json"
    existing_by_id: dict[str, Any] = {}
    if args.merge_existing and summary_path.exists():
        prev = json.loads(summary_path.read_text(encoding="utf-8"))
        for item in prev.get("targets", []):
            existing_by_id[item["id"]] = item

    prepared: list[tuple[dict[str, Any], Path]] = []
    for target in targets:
        repo_dir = ensure_repo(target, args.repos_dir, prepare_fetch=True)
        prepared.append((target, repo_dir))

    if args.prepare_only:
        print(f"Prepared {len(prepared)} repositories successfully.")
        return 0

    def save_summary(updated_entry: dict[str, Any]) -> None:
        existing_by_id[updated_entry["id"]] = updated_entry
        ordered = [existing_by_id[t["id"]] for t in spec["targets"] if t["id"] in existing_by_id]
        payload = {
            "schema_version": 1,
            "environment": env_info,
            "targets": ordered,
        }
        summary_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    for target, repo_dir in prepared:
        print(f"\n=== Benchmarking {target['label']} ({target['tier']}) ===")
        updated = run_target_suite(
            target,
            repo_dir,
            args.jobs,
            args.runs,
            modes,
            existing_entry=existing_by_id.get(target["id"]) if args.merge_existing else None,
            cm_jobs=args.cm_jobs,
            cm_timeout_s=args.cm_timeout,
            cm_memory_max=args.cm_memory_max or None,
            on_checkpoint=save_summary,
        )
        save_summary(updated)

    print(f"\nWrote benchmark summary to {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
