#!/usr/bin/env python3
"""Antigravity PreToolUse thin shim (<= 15 lines) delegating to guard_core.py."""
import json, os, subprocess, sys
GUARD = os.environ.get("ANDROMEDA_GUARD_CORE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "guard_core.py")
WRITES = {"edit_file", "write_file", "replace_file_content", "multi_replace_file_content", "write_to_file"}
try:
    ev = json.loads(sys.stdin.read())
    tc = ev["toolCall"] if isinstance(ev, dict) and isinstance(ev.get("toolCall"), dict) else {}
    name, args = tc.get("name", ""), tc.get("args") or {}
    mode = "bash" if name == "run_command" else ("write" if name in WRITES else None)
    if not mode: raise SystemExit(print(json.dumps({"decision": "allow"})) or 0)
    p = subprocess.run([sys.executable, GUARD, "--mode", mode], input=json.dumps({"tool": name, "path": args.get("Path") or args.get("TargetFile") or "", "command": args.get("CommandLine") or "", "project_root": ev.get("cwd") or os.getcwd(), "role": os.environ.get("ANDROMEDA_ROLE", "")}), text=True, capture_output=True)
    res = json.loads(p.stdout) if p.stdout.strip() else {"decision": "deny", "reason": "guard_core empty output"}
    print(json.dumps({"decision": "allow" if p.returncode == 0 and res.get("decision") == "allow" else ("force_ask" if res.get("decision") == "escalate_tier_c" else "deny"), "reason": res.get("reason", "blocked")}))
except Exception as e: print(json.dumps({"decision": "deny", "reason": f"agy-guard fail-closed: {e}"}))
