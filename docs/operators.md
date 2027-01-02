# Mutation Operators & Safety Rules

This document is the authoritative operator catalog for `turtles` `0.5.5`. Every mutation is injected into a symlink-safe scratch copy of the target workspace using line-preserving, single-build mutant schemata (with two-stage `const fn` handling, `for`-loop range-header schemata, and baseline weak-mutation pre-filtering) — the target repository is never modified.

## 1. Operator Catalog (13 Families, 49 Operators)

All 13 operator families are enabled by default. Each family slug below is accepted by `--operators`, `--exclude-operators`, and `.turtles.toml`.

### Core Expression & Literal Families (7 Families, 32 Operators)

| Family (`slug`) | Count | Operator | Replacements | Evaluation Strategy & Notes |
|---|---:|---|---|---|
| `arithmetic` | 5 | `+` | `-`, `*` | Value binary (`LHS` then `RHS` evaluated once; spliced expressions parenthesized across operator precedence boundaries) |
| | | `-` | `+`, `/` | Value binary |
| | | `*` | `+`, `/` | Value binary |
| | | `/` | `*`, `%` | Value binary |
| | | `%` | `/`, `+` | Value binary |
| `comparison` | 6 | `==` | `!=` | `EqualityFlip`: evaluates `(LHS) == (RHS)` once into `bool` and negates on mutant (`PartialEq`-only, preserves temporary-borrowing coercions) |
| | | `!=` | `==` | `EqualityFlip` (`PartialEq`-only) |
| | | `<` | `==`, `>`, `<=` | `BorrowCompare`: evaluates `&(LHS)` and `&(RHS)` once (`PartialOrd`) |
| | | `<=` | `<`, `>` | `BorrowCompare` (`PartialOrd`) |
| | | `>` | `==`, `<`, `>=` | `BorrowCompare` (`PartialOrd`) |
| | | `>=` | `>`, `<` | `BorrowCompare` (`PartialOrd`) |
| `logical` | 2 | `&&` | `||` | Short-circuiting switch (preserves right-hand short-circuiting) |
| | | `||` | `&&` | Short-circuiting switch |
| `bitwise` | 5 | `&` | `|`, `^` | Value binary |
| | | `|` | `&`, `^` | Value binary; `| -> ^` is suppressed when operands (including multi-operand chains) are proven disjoint constant bitflags (`disjoint_bitflag`) |
| | | `^` | `|`, `&` | Value binary |
| | | `<<` | `>>` | Value binary |
| | | `>>` | `<<` | Value binary |
| `compound_assign` | 10 | `+=` | `-=`, `*=` | Evaluates `RHS` before `&mut (LHS)` (matches Rust evaluation order) |
| | | `-=` | `+=`, `/=` | Compound assign |
| | | `*=` | `+=`, `/=` | Compound assign |
| | | `/=` | `*=`, `%=` | Compound assign |
| | | `%=` | `/=`, `+=` | Compound assign |
| | | `&=` | `|=`, `^=` | Compound assign |
| | | `|=` | `&=`, `^=` | Compound assign |
| | | `^=` | `|=`, `&=` | Compound assign |
| | | `<<=` | `>>=` | Compound assign |
| | | `>>=` | `<<=` | Compound assign |
| `unary` | 2 | `!` | `delete_not` | Evaluates operand once and deletes `!` on mutant |
| | | `-` | `delete_neg` | Evaluates operand once and deletes `-`; signed-minimum literals (`-128i8`, `-32768i16`, `-2147483648i32`, etc.) are skipped as `non_switchable_operator` |
| `bool_literal` | 2 | `true` | `false` | Boolean literal flip |
| | | `false` | `true` | Boolean literal flip |

### Function, Control-Flow, Async & Stdlib Families (6 Families, 17 Operators)

| Family (`slug`) | Count | Operator Token | Replacements | Mechanism & Bounds |
|---|---:|---|---|---|
| `fn_value` | 1 | `fn` | Return-type-driven early-return values (see below) | Single-line early-return prologue placed safely after inner attributes; bounded by `MAX_FN_VALUE_TYPE_DEPTH = 128` and `MAX_FN_VALUE_CANDIDATES_PER_FN = 12` |
| `match_arm` | 1 | `=>` | `delete_arm` | Guard-based arm bypass on `match` expressions that contain an unguarded catch-all arm (preserves exhaustiveness) |
| `match_arm_guard` | 1 | `if` | `true`, `false` | Replaces boolean match arm guards while preserving inner expressions; skips `if let` guards |
| `condition_negation` | 1 | `cond` | `!cond` | Evaluates bare `if` / `else if` / `while` boolean condition once and negates on mutant (skips `if let` / `while let` and let-chains) |
| `method_swap` | 12 | `saturating_add` | `saturating_sub` | Shared-borrow (`MethodSwapBorrow` reborrow-safe for `&mut T` receivers) + 1 arg |
| | | `saturating_sub` | `saturating_add` | Shared-borrow (`MethodSwapBorrow`) + 1 arg |
| | | `checked_add` | `checked_sub` | Shared-borrow (`MethodSwapBorrow`) + 1 arg |
| | | `checked_sub` | `checked_add` | Shared-borrow (`MethodSwapBorrow`) + 1 arg |
| | | `wrapping_add` | `wrapping_sub` | Shared-borrow (`MethodSwapBorrow`) + 1 arg |
| | | `wrapping_sub` | `wrapping_add` | Shared-borrow (`MethodSwapBorrow`) + 1 arg |
| | | `is_some` | `is_none` | Shared-borrow receiver (`&(RECV)`), 0 args |
| | | `is_none` | `is_some` | Shared-borrow receiver, 0 args |
| | | `is_ok` | `is_err` | Shared-borrow receiver, 0 args |
| | | `is_err` | `is_ok` | Shared-borrow receiver, 0 args |
| | | `min` | `max` | Value receiver, 0 or 1 arg (covers both `Ord::min(other)` and `Iterator::min()`) |
| | | `max` | `min` | Value receiver, 0 or 1 arg (covers both `Ord::max(other)` and `Iterator::max()`) |
| `select_arm` | 1 | `select!` | `select_arm` | Bounded selective descent into `tokio::select!` and `futures::select!` arm bodies after `=>`, applying all other enabled families inside arm bodies while respecting delimiter depth caps (`128`) and safety/cfg exclusions |

### `fn_value` Replacement Templates

When `fn_value` is enabled, `turtles` inspects each eligible function or method return type up to `MAX_FN_VALUE_TYPE_DEPTH = 128` and synthesizes up to `MAX_FN_VALUE_CANDIDATES_PER_FN = 12` deterministic early-return replacements:

- **Core templates (13 labels):**
  - `()` -> `()`
  - `bool` -> `true`, `false`
  - Signed integers (`i8`..`i128`, `isize`) -> `0`, `1`, `-1`
  - Unsigned integers (`u8`..`u128`, `usize`) -> `0`, `1`
  - Floats (`f32`, `f64`) -> `0.0`, `1.0`, `-1.0`
  - `String` -> `::std::string::String::new()`, `::std::string::String::from("xyzzy")`
  - `&str` -> `""`, `"xyzzy"`
- **Recursive & stdlib templates (23 labels):**
  - `Option<T>` -> `::core::option::Option::None`, `::core::option::Option::Some(_)` (recursively populated with `T` candidates)
  - `Result<T, E>` -> `::core::result::Result::Ok(_)` (recursively populated with `T` candidates)
  - `Vec<T>` -> `::std::vec::Vec::new()`, `::std::vec![_]` (recursively populated with `T` candidates)
  - `HashMap` / `BTreeMap` / `HashSet` / `BTreeSet` -> `::std::collections::{HashMap,BTreeMap,HashSet,BTreeSet}::new()`
  - `PathBuf` -> `::std::path::PathBuf::new()`, `::std::path::PathBuf::from("xyzzy")`
  - `OsString` -> `::std::ffi::OsString::new()`, `::std::ffi::OsString::from("xyzzy")`
  - `Cow<'_, str | [T] | Path | OsStr>` -> `::std::borrow::Cow::Borrowed("")`, `::std::borrow::Cow::Borrowed("xyzzy")`, `::std::borrow::Cow::Borrowed(&[])`, `::std::borrow::Cow::Owned(::std::vec![_])`, `::std::borrow::Cow::Borrowed(::std::path::Path::new(""))`, `::std::borrow::Cow::Borrowed(::std::path::Path::new("xyzzy"))`, `::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(""))`, `::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new("xyzzy"))`
  - Tuples `(T1, T2, ...)` -> `(_, ...)` (recursive Cartesian synthesis capped at 12; excess candidates are accounted under `fn_value_excluded` / `fn_tuple_cartesian_cap`)
  - Named/generic types -> `::core::default::Default::default()` (pruned automatically as `unviable` during single-build compilation if the type does not implement `Default`)
- **Const-safe `fn_value` inside `const fn` bodies:** Inside eligible `const fn` declarations, `fn_value` restricts replacements to const-safe literals and constructors (such as `()`, `bool`, integer/float literals, `&str`, `Option::None`/`Some(const)`, `Result::Ok(const)`, and const tuples) so Stage-2 compile-time fallback builds remain valid `const fn` bodies.

### Two-Stage `const fn` Mutation Pipeline (`E0015` / `E0080`)

In `turtles` `0.5.5`, `const fn` bodies are mutated rather than skipped upfront:
1. **Stage 1 (single-build schemata):** `turtles` strips `const` from eligible `const fn` declarations in scratch so runtime callers execute through the fast single-build switch. If a caller (including cross-crate compile-time callers) evaluates the function in a compile-time context and `rustc` emits `E0015`, `turtles` selectively restores `const` on that function during pruning and queues its sites for Stage 2.
2. **Stage 2 (isolated compile-time fallback):** Restored `const fn` sites are evaluated in isolated single-mutant builds. If mutating the body triggers a `rustc` CTFE evaluation failure (`E0080`), `turtles` classifies the mutant directly as `caught` (`const_eval_trap`). All Stage-1/Stage-2 counts are reported in `report.json` (`const_fallback`).

### Weak-Mutation Local-Divergence Pre-Filtering & Timeout Ergonomics

- **Weak-mutation purity eligibility:** During baseline execution, `turtles` injects local-divergence probes (`TURTLES_DIVERGENCE_OUT`) on pure, side-effect-free sites (`BorrowCompare`, `&&`/`||`, and `MatchArmGuard` outside `unsafe`, bounded by `128`-level AST depth). Mutants whose mutated expression never diverges from the baseline value across any reaching test short-circuit immediately to `missed` (`not_infected`) with zero mutant test executions. Pass `--no-weak-mutation` (or set `weak_mutation = false` in `.turtles.toml`) to disable pre-filtering.
- **Index-helper timeout ergonomics:** Mutating loop indices or `for`-loop range headers can induce non-terminating loops; `turtles` bounds each mutant by `max(baseline_ms * timeout_multiplier, min_timeout_ms)` and reaps full process groups / Job Objects cleanly so hanging index-helper mutants classify deterministically as `timeout` (exit `3` by default; pass opt-in `--timeout-as-caught`, default `false`, to classify timeouts as `caught` without caching transient timeouts) without leaking child processes.

## 2. Anti-Noise & Safety Exclusions (11 `SkipCategory` / 16 `SkipMetricCategory`)

`turtles` never silently drops skipped sites. Every excluded site is accounted for under one of 11 closed `SkipCategory` counters in `report.json` (`skips_by_category`) and `DryRunPreview` (`skips_by_category` and `skips_by_file`), and recorded in local OpenTelemetry diagnostics under 16 fine-grained `SkipMetricCategory` labels (`turtles.rewrite.skips_total`):

| `SkipCategory` | `SkipMetricCategory` Label(s) | Rule & Rationale |
|---|---|---|
| `const_context` | `const`, `static`, `const_fn` | Non-function compile-time contexts (`const` / `static` items, enum discriminants, const generic defaults, and `const { ... }` blocks) cannot call the runtime switch. Eligible `const fn` declarations are mutated via the two-stage `E0015`/`E0080` pipeline rather than skipped upfront (the `const_fn` metric label is retained for non-eligible const-function contexts). |
| `array_length` | `array_len` | Array length expressions `[T; N]` require compile-time constants. |
| `pattern` | `pattern` | Match and binding patterns cannot execute runtime switch expressions. |
| `match_guard` | `match_guard` | `if let` match guards (and unswitchable guard forms) are skipped to avoid binding/borrow errors. |
| `unsafe_block` | `unsafe` | `unsafe { ... }` blocks and non-const `unsafe fn` bodies are skipped by default to avoid introducing undefined behavior unless the user explicitly opts in via `--allow-unsafe` / `allow_unsafe = true`. |
| `macro_invocation` | `macro` | Arbitrary macro invocations are not expanded; only bounded `tokio::select!` and `futures::select!` arm bodies are descended into when `select_arm` is enabled. |
| `non_switchable_operator` | `non_switchable` | Operators that cannot be switched safely (such as unary dereference `*` and signed-minimum integer literals like `-128i8`). |
| `disjoint_bitflag` | `disjoint_bitflag` | Suppresses the equivalent `| -> ^` mutant (while keeping `| -> &`) when operands (including multi-operand bitwise OR chains) are statically proven disjoint constant bitflags (integer literals, shifts, or typed/module-local `const` flags). |
| `inactive_cfg` | `inactive_cfg` | Items, out-of-line modules, blocks, statements, or arms gated by `#[cfg(...)]` predicates that evaluate false for the active host target or resolved per-package Cargo feature set (default features, `--features`, `--all-features`, `--no-default-features`, including RFC 3143 `dep:` suppression) are skipped so dead platform and feature branches do not pollute denominators. |
| `fn_value_excluded` | `fn_signature`, `fn_stub_body`, `fn_trivial_body`, `fn_tuple_cartesian_cap` | Excludes `Default::default`, `Debug::fmt`, `Display::fmt`, `-> impl Trait`, unbounded generic type-parameter returns, tuple Cartesian candidates beyond the per-function cap (`SKIP_RULE_VERSION = 10`), raw pointers, `!` (never), `&mut T`, return types deeper than `MAX_FN_VALUE_TYPE_DEPTH` (`128`), stub macro bodies (`todo!()`, `unimplemented!()`, `unreachable!()`, `panic!()`), and trivial bodies that already equal a candidate replacement. |
| `non_default_return` | `non_default_return` | Reclassifies expected `Default` trait-bound `E0277` compile prunes on `Result::Ok(Default::default())` and `Option::Some(Default::default())` `fn_value` mutants into a dedicated skip bucket (`SKIP_RULE_VERSION = 10`) instead of emitting `unviable` verdicts. Non-`Result`/`Option` returns, non-`Default` compile errors, and genuine user-body `Default` errors stay strictly fail-closed (`unviable` or exit `1`). |

### Explicit Non-Goals

- **Proc-macro crates & `build.rs` build scripts:** Recorded under `excluded_targets` and never mutated.
- **Arbitrary macro expansion:** `turtles` rewrites source syntax directly without invoking `rustc` macro expansion; aside from bounded `tokio::select!` / `futures::select!` arm-body descent, macro bodies are reported under `macro_invocation`.
- **`-> impl Trait` return-type substitution in `fn_value`:** Opaque return types cannot reliably share a concrete early-return value alongside the original body in a single-build switch, so `fn_value` excludes `-> impl Trait` under `fn_value_excluded` (`fn_signature`).
- **Unsafe-by-default mutation:** Mutating `unsafe` code is disabled by default and requires explicit opt-in (`--allow-unsafe` or `allow_unsafe = true`).

## 3. Filtering & Policy Controls (CLI & `.turtles.toml`)

### Operator Family Selection

- **CLI flags (repeatable, comma-separated):**
  - `--operators <FAMILY[,FAMILY...]>` — enable only the listed families (for example, `turtles run --operators fn_value,match_arm,method_swap`).
  - `--exclude-operators <FAMILY[,FAMILY...]>` — start from all 13 families and exclude the listed ones (for example, `turtles run --exclude-operators fn_value,select_arm`).
- **`.turtles.toml` keys:**
  ```toml
  schema_version = 1
  operators = ["arithmetic", "comparison", "fn_value"]
  # Or (mutually exclusive with `operators`):
  # exclude_operators = ["select_arm"]
  ```
- **Precedence & fail-closed validation:**
  - CLI overrides `.turtles.toml`: passing `--operators` or `--exclude-operators` on the command line replaces both `operators` and `exclude_operators` from `.turtles.toml`.
  - `--operators` and `--exclude-operators` are mutually exclusive (in CLI arguments and in `.turtles.toml`); specifying both fails closed with exit `1`.
  - Excluding all 13 operator families fails closed with exit `1`.
  - Unknown family names, uppercase/whitespace/control characters, empty lists, tokens exceeding `64` bytes, or more than `64` entries fail closed pre-init with exit `1` and zero disk writes.
  - Active operator filters are included in both the length-framed BLAKE3 verdict cache keys and warm-cache v8 scope descriptors so switching families never serves cross-family stale verdicts.

- **Test & site targeting filters:** Use `--lib` (standalone or combined with `--test-target <TARGET>`) to select library and integration test targets, and `--include-re <REGEX>` / `--exclude-re <REGEX>` to filter mutation sites by item/function path.

### Default-Off `unsafe` Mutation Policy

Mutating inside `unsafe { ... }` blocks and non-const `unsafe fn` bodies is **disabled by default** (`allow_unsafe = false`). Skipped sites are counted under `skips_by_category.unsafe_block`.

To explicitly opt in:
- CLI: `turtles run --allow-unsafe`
- `.turtles.toml`: `allow_unsafe = true`

Enabling or disabling `allow_unsafe` changes the score-series descriptor and is recorded as a score-series break rather than silently mixing denominators.

## 4. Untrusted-Target Execution Trust Boundary

> **Security Warning:** `turtles` compiles and executes the target workspace's `build.rs` build scripts, procedural macros (`proc-macros`), and compiled test binaries **with the invoking user's OS privileges**. Although `turtles` never mutates `build.rs` or proc-macros, enforces `#![forbid(unsafe_code)]`, and confines all scratch, cache, output, and IPC I/O with symlink-safe checks, **untrusted repositories MUST be run inside an external sandbox** (container, VM, or ephemeral unprivileged runner).

See [SECURITY.md](../SECURITY.md) for the full local trust-boundary model, input size/depth caps, and artifact verification procedures.

## 5. Honest Parity Matrix vs `cargo-mutants` v27.1.0

Both `turtles` `0.5.5` and `cargo-mutants` `27.1.0` target stable Rust workspaces, with distinct engineering trade-offs:

| Capability / Dimension | `turtles` `0.5.5` | `cargo-mutants` `27.1.0` |
|---|---|---|
| **Compilation model** | **Single-build mutant schemata + two-stage `const fn`**: compiles the mutated workspace once per run (with iterative per-mutant compiler-error pruning and `E0015` `const fn` restoration), switches active mutants via `TURTLES_MUTANT_ID`, and runs isolated Stage-2 builds for compile-time `const fn` callers (classifying `E0080` CTFE traps as `caught`). | **Per-mutant rebuild**: applies one textual mutation per build slot and runs incremental `cargo` builds per mutant. |
| **Test selection, weak mutation & zero-reach accounting** | Per-test cross-crate reach and baseline weak-mutation local-divergence probing (`--no-weak-mutation` to disable) via zero-dependency `std`-only `AtomicU64` bitsets; short-circuits non-diverging pure sites to `missed` (`not_infected`), runs reaching tests fastest-first with tail-straggler parallelism, and reports zero-reach sites natively as `no_coverage`. | Runs test binaries per mutated build without a built-in reach-pruning or weak-mutation runtime; uncovered mutants report as `MissedMutant`. |
| **Core binary, unary & literal operators** | Full 32-operator coverage across `arithmetic`, `comparison`, `logical`, `bitwise`, `compound_assign`, `unary`, `bool_literal`, with precedence-safe parenthesization. | Full core binary, unary, and boolean literal coverage. |
| **Function body replacement (`fn_value`)** | Core + recursive templates (`Option`, `Result`, `Vec`, maps/sets, `PathBuf`, `OsString`, `Cow`, tuples, `Default::default()`), plus const-safe literals inside `const fn`, capped at depth `128` and `12` candidates/fn (`fn_tuple_cartesian_cap` accounting). **Explicitly skips `-> impl Trait`**, raw pointers, `!`, `&mut T`, and `Default`/`Debug`/`Display` trait impls. | Broad per-mutant textual body replacement, including `-> impl Trait` functions where each mutant compiles independently. |
| **Match arms & guards** | `match_arm` (`delete_arm` on catch-all matches) and `match_arm_guard` (`true` / `false`). | Match arm and guard mutations. |
| **Bare condition negation** | `condition_negation` (`if` / `else if` / `while` boolean condition negation, skipping `if let` / `while let` and let-chains). | Not emitted as a separate bare-condition negation family. |
| **Async `select!` macro descent** | `select_arm` bounded selective descent into `tokio::select!` and `futures::select!` arm bodies after `=>`. | Skips macro invocations. |
| **Symmetric stdlib method swaps** | `method_swap` (12 operators: `saturating_{add,sub}`, `checked_{add,sub}`, `wrapping_{add,sub}`, `is_{some,none}`, `is_{ok,err}`, `min`/`max`). | Not emitted as a built-in symmetric method-swap family. |
| **Bitflag equivalent suppression** | `disjoint_bitflag` suppresses equivalent `| -> ^` on statically proven disjoint constant bitflags (including multi-operand chains, keeping `| -> &`) and reports exact counts. | Emits `| -> ^` without static disjoint-bitflag suppression. |
| **Caching & score-series tracking** | Persistent length-framed BLAKE3 verdict cache (v2) + v8 warm-run short-circuiting (with partial warm-cache compiled-scratch reuse) + `report.json` (`schema_version: 4`) + `outcomes.jsonl` (`schema_version: 4`) + explicit `ScoreSeriesBreak` detection (`operator_added`, `operator_removed`, `skip_rule_changed`, `schema_version_changed`). | Incremental `target/` reuse per worker without a cross-run persistent verdict cache. |
| **Cross-tool comparability** | Cross-tool mutation percentages are **not** directly comparable due to differing operator sets, `-> impl Trait` skips, `disjoint_bitflag` suppression, and single-build vs per-mutant-build score series. Parity verification enforces **zero false-caught verdicts** on shared mutations (including two-stage `const fn` and weak-mutation suites). | Reference baseline (`27.1.0`) for `turtles --export-cargo-mutants-diff` parity checks. |
