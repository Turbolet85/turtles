# Playbook Gaps — turtles

Tracked log of missing Project Overseer playbook guidance or recurring operational friction.
Keep every entry host-sterile (no host paths, usernames, or secrets) and concise (2-3 lines max).

## Entry Format
- `YYYY-MM-DD · chunk · situation · playbook_gap`

## Pruning Cadence
- Operator reviews and prunes this log when entries exceed 20 or at version close, folding validated fixes into `/andromeda-adapt`, skills, or contracts.

## Entries
- 2026-12-02 · chk-u3zyp2dd · `/andromeda-adapt adapt-route` had to inspect contracts and `_lib/*.py` to discover `@chunk in=<epoch_id> after=<chunk_id>` placement syntax, `spine_chunk` ordering, and why `gate.py hygiene` without `--marker` reports `read 0` on untracked `.ndjson` journals · Document `@chunk` placement grammar, `spine_chunk`/`markerless` views, and explicit untracked-journal hygiene verification in `andromeda-adapt/SKILL.md`.
- 2026-12-02 · chk-pwj7nc56 · Subagent shells lacked `OPENROUTER_API_KEY` for `systemone` fanouts (`fanout.py` exit `3`) and SSH-attached `agy` subprocesses fell back to stale file-based token storage instead of the active desktop keyring · Add a preflight note in Overseer/phase skills for provider env-file sourcing and SSH keyring env hygiene before running fanouts.
- 2026-12-02 · chk-pwi6llp7 · `brief.py build` keeps embedding a historical `frontier_rescue` `escalation.json` from an already-completed chunk in Section 5 (`has_escalation: true`) alongside active chunks · Filter or ignore `escalation.json` files belonging to chunks already marked `complete` in `brief.py build`.
- 2026-12-02 · chk-u3zyp2dd · `operator-pass.py run` emitted `status: "green"` when the plan had a `ci.py conclusion` operator gate without an explicit `git push` gate, even though `ci.py` returned `ci_verdict: "not on the remote"` · Fail closed in `operator-pass.py` whenever `ci_verdict` is non-green (including `"not on the remote"`) and ensure fast-forward push precedes CI polling.
- 2026-12-02 · chk-u3zyp2dd · `ci.py conclusion --sha <sha> --wait 1800` polled 59 times reporting `checks 0/6 · runs 0` after the GitHub Actions workflow run for that SHA had already finished 6/6 `success` (`gh run view` confirmed) · Investigate `ci.py` check-run/workflow-run SHA lookup query so completed runs on fresh pushes are detected immediately.
- 2026-12-02 · chk-ooywwmdk · Passing `--chunk <chunk_id>` to `phase.py prep --auto-promote` bypassed `_mint_marker()` (`phase.py:507`) and minted non-date marker `chk-ooywwmdk`, later breaking `sidecar.py` (`rows-land` exit `3`) and `_lib/spine.py:537` (`check_date` ASCII comparison `'2026-12-02' < 'chk-...'`); recovered cleanly via `route.py abort --mode return` · Validate `--chunk` against `YYYY-MM-DD-<slug>` in `phase.py prep`/`route.py promote`, guard `_lib/spine.py:537` with `DATE_RE`, and warn in `andromeda-phase/SKILL.md` never to pass a raw `chk-*` ID to `--chunk`.
