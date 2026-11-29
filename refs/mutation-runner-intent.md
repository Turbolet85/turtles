# Intent — a fast mutation-testing runner for Rust (working name: none yet)

Drafted 2026-11-28 by the escher overseer on the founder's word: a new greenfield project, built to dogfood the new
machinery on real work, replacing a tool that holds escher and Viola back. This file is the seed for the project's
`intent.md`; nothing here is decided except what the section «Fixed by the founder» lists.

## Why — the pain, measured on escher

Mutation testing answers the one question coverage cannot: would a test notice if this line were wrong. Today the
pair runs it through cargo-mutants, and it does not fit the work:

- **It is too slow to run.** 63–186 s per mutant at 6 jobs (measured 2026-11-19); the Epoch 4 boundary's in-diff scope
  was 1,091 mutants, about 27 h of wall time. blitz-dom whole is 8,552 mutants — days.
- **So it is not run.** The tier was narrowed at Epoch 2, put off at Epoch 3 and skipped whole at Epoch 4. blitz-dom has
  gone unscored four audit records running, seven_guis nine. The gate exists on paper.
- **It eats the host.** `target/mutants-tmp` reached 238 GB; each job is a whole build and link (`rust-lld` runs about
  17 threads no limit bounds), so a tier stalls every other project on the shared machine.
- **Its timing is fragile.** Timeouts are wall-clock, so a pause mid-unit or a loaded host reads live mutants as
  timeouts; rates measured at 6 jobs do not hold at 5.

The cause is one design choice: every mutant is its own incremental build, link and full test run. Nothing about the
tests is slow.

## What for — the outcome

A mutation runner fast enough that a whole unit is scored at every epoch boundary without asking anyone, and an
in-diff scope is scored inside a chunk. The measure is seconds per mutant and wall time per unit, on the same code
and the same host as the figures above.

Proposed targets, to be set by the founder once a first measurement exists (none is a measurement today):
- escher-driver's in-diff scope (420 mutants, about 10 h today) in minutes, not hours;
- a second run over an unchanged tree in seconds (everything answered from the cache);
- disk bounded by one extra build directory, not one per job.

## Fixed by the founder (2026-11-28)

- **Built from scratch, done properly** — a real project to work on, not a wrapper around an existing tool.
- **Stable Rust only.** No nightly, no compiler driver, no `rustc-dev`.
- **No side dependencies.** Nothing to install beside the toolchain: no LLVM tools, no coverage tool, no external
  test runner. (Open below: how far this reaches into the crate graph.)

## The idea — how it gets fast

1. **One build for all mutants.** The tool rewrites a copy of the source so that each mutant is a branch under a
   switch: the original expression runs unless mutant N is active. The tree is compiled once; a mutant is then a run
   of the already-built test binaries with a number. Per-mutant compile and link disappear.
2. **Reach recorded by the same switch.** Each mutation site also records that it was executed. One unmutated run of
   the tests gives the map «which test reaches which site» with no coverage tool. A mutant runs only the tests that
   reach it, fastest first, stopping at the first failure. A site no test reaches is reported `missed` without a run.
3. **A verdict cache.** A verdict is stored under a key of the mutated code, the mutation and the tests that reach
   it. An unchanged function with unchanged tests is not re-run. A whole large unit is paid for once.
4. **Parallelism and shards.** With no build, mutants are short independent processes: every core is busy and nothing
   contends for the linker. The same binary plus a range of mutant numbers is a shard for another machine or a CI
   runner (free for a public repository).
5. **Timeouts from the test's own baseline**, per test, as a multiple of its unmutated time on this run — never a
   wall-clock budget for a unit.

GPU: no. The work is the compiler, the linker and branchy test code; there is nothing data-parallel to move.

## Prior art — read, not reused

- **cargo-mutants** (stable, maintained): one incremental build per mutant; its operator set and its report shape are
  what the pair's audit ledger reads today.
- **mutest-rs** (University of Sheffield, a research tool): already builds all mutants into one executable and
  batches several mutants per run — but as a rustc driver pinned to a nightly (`nightly-2026-07-18`, `rustc-dev`,
  `llvm-tools`), installed from source, no releases. Its papers are the reference for the single-build design and for
  batching. On the pages read, no coverage-based test selection, no cross-run cache, no sharding was stated.
- Not found on stable: any maintained tool that compiles mutants once.

## Expected pitfalls

**The single build is all-or-nothing.**
- One mutant that does not type-check breaks the build for every mutant. Without a type checker the tool cannot know
  in advance that `a - b` exists where `a + b` does, or that a type has a `Default`. It needs a loop: build, map each
  compiler error back to its mutant, drop it as `unviable`, rebuild — and that loop must converge in few rounds or
  the build time comes back.
- A mutation that changes a type or a signature cannot live under a runtime switch at all. Either such operators are
  left out, or they take a slower per-mutant path, stated as such in the report.

**Rewriting Rust without changing its meaning.**
- Both arms of a switch must borrow-check: operands are evaluated once, moved values are not used twice, `&&` and `||`
  keep their short circuit, a mutated `return`, `break` or `?` keeps its control flow.
- `const`, `static`, `const fn`, array lengths, patterns and match guards cannot read a runtime switch.
- Code inside a macro invocation is tokens, not syntax; code a macro generates is invisible. What is skipped is
  counted and reported, never silently absent from the denominator.
- `unsafe` blocks: a mutant there can be undefined behaviour instead of a wrong answer. Skipped by default.
- Shifted lines break tests that read `line!()`, `file!()`, snapshot files or `include_str!` paths; the rewrite must
  keep every original line on its line, or such tests read red on the unmutated baseline.
- Generic code is compiled once but instantiated many times; proc-macro crates and build scripts run at compile time
  and must not be mutated.

**Running tests honestly.**
- The switch is global, so one mutant is one process; libtest runs tests as threads, so the tool drives the test
  binaries itself (list, then run by exact name). Process start per test is the new floor of the cost.
- Batching several mutants into one run (mutest-rs's technique) is only sound when their reach sets do not overlap.
- Integration tests often live in a different crate than the code (escher: `blitz-tests` tests `escher-driver`), so
  the whole workspace is rewritten and built, and reach is tracked across crates.
- Tests that share a port, a socket, a temp directory or a global lock fail under real parallelism; escher's stand
  tests already read red under host contention. The baseline must run at the same parallelism as the mutants, twice,
  and a test that is not stable there is excluded and named.
- A mutant can loop forever, exhaust memory or abort; each is a verdict, and none may take the runner down.
- Mutants that change nothing observable (equivalent mutants) inflate `missed`; the report must let a human mark one
  once and have it stay marked.

**The cache can lie.**
- A verdict depends on everything the mutated function calls and everything its tests call, not on its own text. A
  key that is too narrow serves a stale `caught`. Start with a key that is obviously too wide (the crate and its
  tests) and narrow it only with a measurement that it stays correct.

**Fitting the work it is for.**
- Scores will not be comparable with cargo-mutants' history: different operators, different mutant counts. The audit
  ledger needs a stated break in the series, not a silent one.
- The audit's tier reads units, in-diff scopes, shards, caps and a `declined` state; the report format is part of the
  product, and the pair's audit letter is its first consumer.
- An instrumented build is larger and slower to compile than a plain one; if the one build takes longer than the
  tests it saves, small crates get slower. Measure the break-even.

## Open forks — the founder's, before the first chunk

1. **How far «no side dependencies» reaches.** Parsing Rust needs a parser. Using `syn` (the ecosystem's parser, pure
   Rust, stable) is a crate dependency, not a tool to install. Writing a Rust parser from scratch is a second project
   inside this one, and it must track the language. Lean: `syn` and nothing heavier; zero crates is his to choose
   with that price named.
2. **The operator set.** cargo-mutants' set (so scores can be compared for a while), mutest-rs's eighteen, or a set
   chosen by what a runtime switch can express.
3. **Unviable operators:** left out, or a slower per-mutant path beside the fast one.
4. **Scope of the first version:** one crate with its own tests, or a workspace from the first chunk (escher needs
   the workspace; the first is far smaller).
5. **Where it lives and how it is licensed** — public, as escher is, or private.

## The stand — how it is proven

Real code, not fixtures alone: escher-driver first (420 in-diff mutants, tests in another crate, about 10 h on the
current tool), then a Viola crate, then blitz-dom whole as the size test. Each claim is a number measured on the same
host and tree beside the current tool's number, and a sample of verdicts is checked against cargo-mutants' verdicts
for the same mutations — a fast tool that answers wrongly is worth less than the slow one.
