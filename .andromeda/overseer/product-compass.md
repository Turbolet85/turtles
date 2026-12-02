# Product Compass — turtles

> Derived from doc:turtles-0.1.0/intent by `brief.py init` (keep <= 4096 B, UTF-8 LF-only, host-path & secret free).

## Purpose
- Drafted 2026-11-28 by the escher overseer on the founder's word: a new greenfield project, built to dogfood the new
- machinery on real work, replacing a tool that holds escher and Viola back. This file is the seed for the project's
- `intent.md`; nothing here is decided except what the section «Fixed by the founder» lists.

## Core Principles
- Mutation testing answers the one question coverage cannot: would a test notice if this line were wrong. Today the
- pair runs it through cargo-mutants, and it does not fit the work:

## Anti-Goals
- Avoid unapproved scope drift, breaking changes, or bypassing verification gates.

## User Quality Bar
- Ship changes only after offline verification, hygiene checks, and acceptance gates pass.
