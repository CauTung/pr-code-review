#!/usr/bin/env python3
"""
Diff-Scoped Security, Loop, Complexity & Reliability Scanner (`scripts/diff_risk_audit.py`).

SSOT Architecture:
1. When sibling `process-task` is present (`env_paths.resolve_process_task_root()`),
   delegates directly to `process-task/scripts/security/audit_diff_quality.py --base <base> --head <head> --json`
   so all security/loop/complexity rules live in ONE Single Source of Truth.
2. When `pr-code-review` is installed standalone on a machine without `process-task`,
   falls back transparently to the built-in zero-dependency scanner below.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Tuple

from env_paths import resolve_process_task_root

IGNORED_EXTS = (
    ".md", ".json", ".lock", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".woff", ".woff2", ".css", ".scss", ".min.js", ".min.css", ".map", ".yml", ".yaml",
)
IGNORED_DIRS = {"tasks", "tests", "__tests__", "test", "spec", "fixtures", "mocks", "node_modules", "vendor"}
SUPPRESS_TOKENS = ("cr-ignore", "pt-ignore", "nosec", "noqa")

LOOP_HEADER_RE = re.compile(
    r"\b(?:for\s*\(|for\s+[A-Za-z0-9_,\s]+\s+in\b|while\s*\(|while\s+True\b|\.forEach\s*\(|foreach\s*\()"
)
UNBOUNDED_LOOP_START_RE = re.compile(r"(?:\bwhile\s*\(\s*true\s*\)|\bwhile\s+True\s*:|\bfor\s*\(\s*;\s*;\s*\))")
LOOP_EXIT_GUARD_RE = re.compile(r"\b(?:break|return|throw|raise|sys\.exit)\b")
LOOP_IO_CALL_RE = re.compile(
    r"(?:\bawait\s+(?:fetch|axios|prisma\.|db\.|pool\.query|client\.query)|\brequests\.(?:get|post|put|patch|delete)|\.execute\(|->query\()"
)
HANDLER_PATH_RE = re.compile(r"(?:route|controller|handler|api|server|pages/api|app/api)", re.IGNORECASE)
ORM_TAGGED_SQL_RE = re.compile(r"\b(?:sql|Prisma\.sql|SQL)\s*`")
RAW_SQL_ESCAPE_RE = re.compile(r"\bsql\.raw\s*\(")

LINE_RULES: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "SQL_INTERPOLATION",
        "CRITICAL",
        re.compile(r"""(?:f["']|`)\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'`]*[\{$]\{?""", re.IGNORECASE),
        "SQL query built via string interpolation; use parameterized queries / bind variables.",
    ),
    (
        "SHELL_INJECTION_RISK",
        "CRITICAL",
        re.compile(r"""\b(?:subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|child_process\.exec\(\s*`[^`]*\$\{)"""),
        "Shell execution with `shell=True` or interpolated command string; pass an argv list instead.",
    ),
    (
        "XSS_OR_CODE_EVAL_SINK",
        "CRITICAL",
        re.compile(
            r"""(?:\.\s*(?:innerHTML|outerHTML)\s*(?:\+?=)|\bdangerouslySetInnerHTML\b|\bv-html\s*=|\{!!\s*.+?\s*!!\}|\bdocument\.write\s*\(|\beval\s*\(|\bnew\s+Function\s*\()"""
        ),
        "Unsafe DOM XSS or dynamic code-evaluation sink; sanitize/escape or use safe text/template APIs.",
    ),
    (
        "SWALLOWED_EXCEPTION",
        "WARN",
        re.compile(r"""(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|\.catch\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)|^\s*except(?:\s+[A-Za-z0-9_.,\s]+)?:\s*pass\s*$)"""),
        "Exception swallowed silently without logging or error handling.",
    ),
    (
        "SELECT_STAR_QUERY",
        "WARN",
        re.compile(r"""(?:["'`]\s*SELECT\s+\*\s+FROM\b|\.(?:findAll|objects\.all)\(\s*\))""", re.IGNORECASE),
        "Unbounded `SELECT *` or `.findAll()`/`.all()` without explicit columns/LIMIT/pagination.",
    ),
    (
        "MISSING_HTTP_TIMEOUT",
        "WARN",
        re.compile(r"""\b(?:requests\.(?:get|post|put|patch|delete|request)|urllib\.request\.urlopen)\((?![^)]*\btimeout\s*=)"""),
        "Outbound HTTP call missing explicit `timeout=` can hang workers indefinitely.",
    ),
    (
        "SYNC_IO_IN_HANDLER",
        "WARN",
        re.compile(r"""\b(?:fs\.(?:readFileSync|writeFileSync|readdirSync|statSync)|child_process\.execSync)\("""),
        "Synchronous blocking I/O inside a request handler/API path.",
    ),
]


def is_ignored_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/")
    if norm.lower().endswith(IGNORED_EXTS):
        return True
    base = os.path.basename(norm)
    if base.startswith("test_") or ".spec." in base or ".test." in base:
        return True
    parts = [p for p in norm.split("/") if p]
    return any(seg in IGNORED_DIRS for seg in parts[:-1])


def extract_added_hunks(repo_dir: Path, base_ref: str, head_sha: str) -> Dict[str, List[Tuple[int, str]]]:
    """Extract only newly added `+` lines per file from `git diff -U0 base_ref...head_sha`."""
    res = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "-U0", f"{base_ref}...{head_sha}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if res.returncode != 0:
        return {}

    file_lines: Dict[str, List[Tuple[int, str]]] = {}
    cur_file = ""
    cur_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for raw in res.stdout.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
            continue
        if raw.startswith("+++ /dev/null"):
            cur_file = ""
            continue
        m_h = hunk_re.match(raw)
        if m_h:
            cur_line = int(m_h.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++") and cur_file:
            file_lines.setdefault(cur_file, []).append((cur_line, raw[1:]))
            cur_line += 1
    return file_lines


def scan_added_lines(file_lines: Dict[str, List[Tuple[int, str]]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []

    for file_path, numbered_lines in sorted(file_lines.items()):
        if is_ignored_path(file_path):
            continue

        has_clear_interval = any("clearInterval" in txt for _, txt in numbered_lines)
        loop_window = 0
        outer_loop_indent = -1
        outer_loop_ttl = 0

        for idx, (ln, raw_txt) in enumerate(numbered_lines):
            stripped = raw_txt.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            if any(tok in raw_txt for tok in SUPPRESS_TOKENS):
                continue

            indent = len(raw_txt) - len(raw_txt.lstrip(" \t"))

            if UNBOUNDED_LOOP_START_RE.search(stripped):
                lookahead = numbered_lines[idx + 1 : idx + 13]
                has_exit = any(LOOP_EXIT_GUARD_RE.search(l_txt) for _, l_txt in lookahead)
                if not has_exit:
                    findings.append({
                        "rule": "INFINITE_LOOP_RISK",
                        "severity": "WARN",
                        "file": file_path,
                        "line": ln,
                        "snippet": stripped[:120],
                        "message": "Unbounded `while (true)` / `for (;;)` loop without visible `break`/`return`/`throw` exit guard.",
                    })

            if LOOP_HEADER_RE.search(stripped):
                if outer_loop_ttl > 0 and indent > outer_loop_indent:
                    findings.append({
                        "rule": "NESTED_LOOP_QUADRATIC",
                        "severity": "WARN",
                        "file": file_path,
                        "line": ln,
                        "snippet": stripped[:120],
                        "message": "Nested loop detected (potential O(n^2) complexity on unbounded inputs; consider Map/Set lookup).",
                    })
                outer_loop_indent = indent
                outer_loop_ttl = 8
                loop_window = 6
            else:
                if outer_loop_ttl > 0:
                    outer_loop_ttl -= 1
                    if indent <= outer_loop_indent:
                        outer_loop_ttl = 0
                if loop_window > 0:
                    loop_window -= 1
                    if LOOP_IO_CALL_RE.search(stripped):
                        findings.append({
                            "rule": "N_PLUS_ONE_IO_IN_LOOP",
                            "severity": "WARN",
                            "file": file_path,
                            "line": ln,
                            "snippet": stripped[:120],
                            "message": "Network or DB I/O inside a loop (potential N+1 latency cliff; batch or hoist query).",
                        })

            if "setInterval(" in stripped and not has_clear_interval:
                findings.append({
                    "rule": "UNCLEANED_INTERVAL",
                    "severity": "WARN",
                    "file": file_path,
                    "line": ln,
                    "snippet": stripped[:120],
                    "message": "`setInterval()` added without matching `clearInterval` cleanup in added code.",
                })

            for rule_id, sev, pat, msg in LINE_RULES:
                if rule_id == "SYNC_IO_IN_HANDLER" and not HANDLER_PATH_RE.search(file_path):
                    continue
                if pat.search(stripped):
                    if rule_id == "SQL_INTERPOLATION" and ORM_TAGGED_SQL_RE.search(stripped) and not RAW_SQL_ESCAPE_RE.search(stripped):
                        continue
                    findings.append({
                        "rule": rule_id,
                        "severity": sev,
                        "file": file_path,
                        "line": ln,
                        "snippet": stripped[:120],
                        "message": msg,
                    })

    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    warn_count = sum(1 for f in findings if f["severity"] == "WARN")
    return {
        "engine": "standalone-fallback",
        "passed": critical_count == 0,
        "critical_count": critical_count,
        "warn_count": warn_count,
        "findings": findings[:50],
    }


def _delegate_to_process_task(repo_dir: Path, base_ref: str, head_sha: str) -> Dict[str, Any] | None:
    pt_root = resolve_process_task_root()
    if not pt_root:
        return None
    ssot_script = pt_root / "scripts" / "security" / "audit_diff_quality.py"
    if not ssot_script.is_file():
        return None

    proc = subprocess.run(
        [sys.executable, str(ssot_script), str(repo_dir), "--base", base_ref, "--head", head_sha, "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except Exception:
        return None

    crit = int(data.get("critical_count") or 0)
    warn = int(data.get("warning_count") or 0)
    return {
        "engine": "process-task/audit_diff_quality.py",
        "passed": crit == 0,
        "critical_count": crit,
        "warn_count": warn,
        "findings": (data.get("findings") or [])[:50],
    }


def scan_diff_risks(repo_dir: Path, base_ref: str, head_sha: str) -> Dict[str, Any]:
    """
    Run diff-scoped security, loop, complexity, and reliability scan on `base_ref...head_sha`.
    Prefers `process-task/scripts/security/audit_diff_quality.py` (SSOT) when available,
    falling back to the standalone scanner on machines without `process-task`.
    """
    delegated = _delegate_to_process_task(repo_dir, base_ref, head_sha)
    if delegated is not None:
        return delegated

    file_lines = extract_added_hunks(repo_dir, base_ref, head_sha)
    return scan_added_lines(file_lines)
