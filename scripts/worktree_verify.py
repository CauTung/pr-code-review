#!/usr/bin/env python3
"""
Isolated Detached-Worktree Code Verification Engine (`scripts/worktree_verify.py`).

Portable, zero-hardcoding verification for Merge Requests / Pull Requests:
- Fetches remote refs without touching the active working tree or branch
- Verifies clean mergeability via `git merge-tree --write-tree`
- Audits staging blacklist, secret leaks, and optional `forbidden_identity_terms`
- Integrates dynamically with sibling `process-task` scanners when installed
- Executes auto-detected stack quality gates IN PARALLEL inside an ephemeral detached worktree
- Provides token-budgeted diff slicing (`extract_token_budgeted_diff`) for fast Round 1 & Round N reviews
"""

from __future__ import annotations

import concurrent.futures
import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from context_radar import scan_context_radar
from diff_risk_audit import (
    _is_test_file,
    _path_matches,
    detect_scope_drift,
    extract_diff_hunks,
    scan_diff_risks,
)
from env_paths import resolve_forbidden_identity_terms, resolve_process_task_root, resolve_review_settings
from findings import (
    classify_risk_surfaces,
    detect_ui_files,
    mask_obj,
    mask_secrets,
    render_verification_block,
    select_adversarial_probes,
)
from repo_resolver import detect_repo_stack

BLACKLIST_PREFIXES = (
    "tasks/",
    ".gemini/",
    ".ai/",
    ".claude/",
    ".agents/",
    ".browser/",
)

BLACKLIST_EXACT_OR_GLOB = re.compile(
    r"(?:^|/)(?:\.env(?:\..+)?|.*\.(?:pem|key|p12|pfx))$",
    re.IGNORECASE,
)

GENERATED_LOCK_FILES = {
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "poetry.lock",
    "cargo.lock",
}

GENERATED_PATH_RE = re.compile(
    r"(?:^|/)migrations/meta/[^/]*_snapshot\.json$|_snapshot\.json$|\.snap$|\.min\.(?:js|css)$|\.map$",
    re.IGNORECASE,
)

ARCHIVE_MEDIA_EXTS = (".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z", ".mov", ".mp4")
INTERNAL_DOC_PATH_RE = re.compile(
    r"(?:^|/)(?:docs/estimates|estimates|docs/verification/evidence)/",
    re.IGNORECASE,
)
INTERNAL_DOC_LEAK_RE = re.compile(
    r"(?:vibe\s*coding|ai\s*estimate|không\s*dùng\s*ai)",
    re.IGNORECASE,
)
PRETTIER_EXTS = (
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".json", ".css", ".scss", ".md", ".yml", ".yaml",
)

DIFF_EXCLUDE_PATHSPECS = [
    ":(exclude)pnpm-lock.yaml",
    ":(exclude)package-lock.json",
    ":(exclude)yarn.lock",
    ":(exclude)*_snapshot.json",
    ":(exclude)*.snap",
    ":(exclude)*.min.js",
    ":(exclude)*.min.css",
    ":(exclude)*.map",
]


def is_generated_path(path_str: str) -> bool:
    """Return True for lockfiles, migration snapshots, test snapshots, and minified assets."""
    norm = (path_str or "").replace("\\", "/").strip()
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1].lower()
    if base in GENERATED_LOCK_FILES:
        return True
    return bool(GENERATED_PATH_RE.search(norm))


_CONFIG_EXACT_BASENAMES = {
    "package.json", "tsconfig.json", "jsconfig.json", "pyproject.toml",
    "cargo.toml", "go.mod", "go.sum", "composer.json", "gemfile",
    "dockerfile", "makefile", "cmakelists.txt", ".gitignore", ".gitattributes",
    ".gitlab-ci.yml", "docker-compose.yml", "docker-compose.yaml",
}
_DOCS_STYLE_EXTS = (
    ".md", ".txt", ".rst", ".css", ".scss", ".sass", ".less",
    ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".woff", ".woff2", ".json", ".yml", ".yaml", ".toml", ".xml", ".csv",
)


def classify_diff_file(path_str: str) -> str:
    """Classify a changed path into `generated` | `test` | `config` | `docs_style` | `logic`."""
    norm = (path_str or "").replace("\\", "/").lstrip("./")
    if is_generated_path(norm):
        return "generated"
    if _is_test_file(norm):
        return "test"
    low = norm.lower()
    base = low.rsplit("/", 1)[-1]
    if (
        base in _CONFIG_EXACT_BASENAMES
        or base.startswith((".env", ".eslintrc", ".prettierrc", "tsconfig."))
        or re.search(r"(?:^|/)(?:config/|\.github/workflows/|\.vscode/|\.idea/)", low)
        or re.search(r"config\.[a-z0-9]+$", base)
    ):
        return "config"
    if low.endswith(_DOCS_STYLE_EXTS):
        return "docs_style"
    return "logic"


def _repo_has_test_suite(repo_dir: Path, base_ref: str) -> bool:
    """Return True if `base_ref` already tracks at least one test file."""
    res = run_cmd(["git", "ls-tree", "-r", "--name-only", base_ref], cwd=repo_dir, timeout=5)
    if res.returncode != 0:
        return False
    return any(_is_test_file(line.strip()) for line in res.stdout.splitlines() if line.strip())


def _parse_semver_tuple(raw: str) -> Tuple[int, int, int]:
    nums = re.findall(r"\d+", raw or "")
    vals = [int(n) for n in nums[:3]]
    while len(vals) < 3:
        vals.append(0)
    return (vals[0], vals[1], vals[2])


def resolve_node_bin_dir(worktree_dir: Path) -> Optional[Path]:
    """
    Resolve a matching Node binary directory from `.nvmrc`, `.node-version`, or `package.json#engines.node`
    using standard version-manager roots (nvm, fnm, volta, asdf) without hardcoded user paths.
    """
    raw_spec = ""
    for fname in (".nvmrc", ".node-version"):
        fp = worktree_dir / fname
        if fp.is_file():
            try:
                raw_spec = fp.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip()
                if raw_spec:
                    break
            except Exception:
                pass

    if not raw_spec:
        pkg_file = worktree_dir / "package.json"
        if pkg_file.is_file():
            try:
                pkg = json.loads(pkg_file.read_text(encoding="utf-8"))
                raw_spec = str(((pkg.get("engines") or {}).get("node") or "")).strip()
            except Exception:
                raw_spec = ""

    if not raw_spec:
        return None

    m = re.search(r"([><=^~]*)\s*v?(\d+(?:\.\d+){0,2})", raw_spec)
    if not m:
        return None
    op = m.group(1) or ""
    req_token = m.group(2)
    req_parts = [int(p) for p in req_token.split(".")]
    req_major = req_parts[0]
    req_tuple = _parse_semver_tuple(req_token)

    home = Path.home()
    nvm_dir = Path(os.environ.get("NVM_DIR") or (home / ".nvm")).expanduser()
    fnm_dirs = [
        Path(os.environ["FNM_DIR"]).expanduser() if os.environ.get("FNM_DIR") else None,
        home / ".fnm",
        home / ".local" / "share" / "fnm",
    ]
    volta_dir = home / ".volta" / "tools" / "image" / "node"
    asdf_dir = home / ".asdf" / "installs" / "nodejs"

    node_exe = "node.exe" if sys.platform.startswith("win") else "node"
    candidates: List[Tuple[Tuple[int, int, int], Path]] = []

    def _collect_install(install_dir: Path, ver_label: str) -> None:
        bin_dir = install_dir if sys.platform.startswith("win") else (install_dir / "bin")
        if not (bin_dir / node_exe).is_file():
            if (install_dir / "bin" / node_exe).is_file():
                bin_dir = install_dir / "bin"
            else:
                return
        ver_clean = ver_label.lstrip("vV")
        ver_tuple = _parse_semver_tuple(ver_clean)
        if ">=" in op:
            if ver_tuple < req_tuple:
                return
        elif "^" in op:
            if ver_tuple[0] != req_major or ver_tuple < req_tuple:
                return
        elif "~" in op:
            req_minor = req_parts[1] if len(req_parts) > 1 else 0
            if ver_tuple[0] != req_major or (len(req_parts) > 1 and ver_tuple[1] != req_minor) or ver_tuple < req_tuple:
                return
        else:
            if ver_tuple[0] != req_major:
                return
            if len(req_parts) == 2 and ver_tuple[1] != req_parts[1]:
                return
            if len(req_parts) >= 3 and ver_tuple != req_tuple:
                return
        candidates.append((ver_tuple, bin_dir.resolve()))

    nvm_versions = nvm_dir / "versions" / "node"
    if nvm_versions.is_dir():
        for entry in nvm_versions.iterdir():
            if entry.is_dir():
                _collect_install(entry, entry.name)

    for fd in fnm_dirs:
        if fd and (fd / "node-versions").is_dir():
            for entry in (fd / "node-versions").iterdir():
                inst = entry / "installation"
                if inst.is_dir():
                    _collect_install(inst, entry.name)

    for root_dir in (volta_dir, asdf_dir):
        if root_dir.is_dir():
            for entry in root_dir.iterdir():
                if entry.is_dir():
                    _collect_install(entry, entry.name)

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]

IDENTITY_ALLOWED_FILES_RE = re.compile(
    r"(?:^|/)(?:commitlint\.config\.[a-z]+|AGENTS\.md|CLAUDE\.md|README\.md|\.github/.*|\.gitlab-ci\.yml|package\.json|composer\.json)$",
    re.IGNORECASE,
)

SECRET_LINE_RE = re.compile(
    r"(?:"
    r"glpat-[A-Za-z0-9_\-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|shp(?:at|ca|pa|ss)_[A-Za-z0-9]{32,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{20,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r"|\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)://[^:\s/@\"']+:[^@\s/\"']{8,}@(?!localhost\b|127\.0\.0\.1\b|postgres\b|db\b|host\b|example\.)"
    r"|\b[A-Z0-9_]*(?:HASH_SECRET|AUTH_SECRET|ENCRYPTION_KEY|JWT_SECRET|API_SECRET|AWS_SECRET_ACCESS_KEY|SMTP_PASSWORD)\s*[:=]\s*['\"](?!change|example|dummy|test|placeholder|replace|your[_-]|xxx|0{8,})[A-Za-z0-9+/=_\-]{16,}['\"]"
    r")"
)
ENV_EXAMPLE_PATH_RE = re.compile(r"\.env(?:\.[A-Za-z0-9_-]+)?\.(?:example|sample|template)$", re.IGNORECASE)


def run_cmd(
    cmd: List[str],
    cwd: Optional[Path] = None,
    timeout: int = 120,
    env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def fetch_mr_refs(
    repo_dir: Path,
    provider: str = "gitlab",
    iid: Optional[int] = None,
    source_branch: Optional[str] = None,
    target_branch: Optional[str] = None,
    remote: str = "origin",
    skip_fetch: bool = False,
) -> Dict[str, str]:
    """Fetch remote refs safely without modifying working tree (can skip duplicate fetch)."""
    if not skip_fetch:
        run_cmd(["git", "fetch", "--prune", remote], cwd=repo_dir, timeout=60)

    resolved_head_ref = ""
    if iid and provider == "gitlab":
        ref_target = f"refs/remotes/{remote}/mr-{iid}"
        if not skip_fetch or run_cmd(["git", "rev-parse", "--verify", ref_target], cwd=repo_dir, timeout=5).returncode != 0:
            res = run_cmd(
                ["git", "fetch", remote, f"merge-requests/{iid}/head:{ref_target}"],
                cwd=repo_dir,
                timeout=60,
            )
            if res.returncode == 0:
                resolved_head_ref = ref_target
        else:
            resolved_head_ref = ref_target
    elif iid and provider == "github":
        ref_target = f"refs/remotes/{remote}/pr-{iid}"
        if not skip_fetch or run_cmd(["git", "rev-parse", "--verify", ref_target], cwd=repo_dir, timeout=5).returncode != 0:
            res = run_cmd(
                ["git", "fetch", remote, f"pull/{iid}/head:{ref_target}"],
                cwd=repo_dir,
                timeout=60,
            )
            if res.returncode == 0:
                resolved_head_ref = ref_target
        else:
            resolved_head_ref = ref_target

    if not resolved_head_ref and source_branch:
        cand = f"{remote}/{source_branch}" if not source_branch.startswith(f"{remote}/") else source_branch
        chk = run_cmd(["git", "rev-parse", "--verify", cand], cwd=repo_dir, timeout=5)
        if chk.returncode == 0:
            resolved_head_ref = cand
        else:
            chk2 = run_cmd(["git", "rev-parse", "--verify", source_branch], cwd=repo_dir, timeout=5)
            if chk2.returncode == 0:
                resolved_head_ref = source_branch

    if not resolved_head_ref:
        raise RuntimeError(
            f"Could not resolve MR/PR head ref (iid={iid}, source_branch={source_branch!r}) in {repo_dir}"
        )

    head_sha = run_cmd(["git", "rev-parse", resolved_head_ref], cwd=repo_dir, timeout=5).stdout.strip()

    resolved_base_ref = ""
    if target_branch:
        cand_base = f"{remote}/{target_branch}" if not target_branch.startswith(f"{remote}/") else target_branch
        if run_cmd(["git", "rev-parse", "--verify", cand_base], cwd=repo_dir, timeout=5).returncode == 0:
            resolved_base_ref = cand_base
        elif run_cmd(["git", "rev-parse", "--verify", target_branch], cwd=repo_dir, timeout=5).returncode == 0:
            resolved_base_ref = target_branch

    if not resolved_base_ref:
        resolved_base_ref = detect_default_base_ref(repo_dir, remote=remote)

    base_sha = run_cmd(["git", "rev-parse", resolved_base_ref], cwd=repo_dir, timeout=5).stdout.strip()
    return {
        "head_ref": resolved_head_ref,
        "head_sha": head_sha,
        "base_ref": resolved_base_ref,
        "base_sha": base_sha,
    }


def detect_default_base_ref(repo_dir: Path, remote: str = "origin") -> str:
    sym = run_cmd(["git", "symbolic-ref", f"refs/remotes/{remote}/HEAD"], cwd=repo_dir, timeout=5)
    if sym.returncode == 0 and sym.stdout.strip():
        return sym.stdout.strip().replace("refs/remotes/", "")
    for name in ("staging", "development", "develop", "main", "master"):
        cand = f"{remote}/{name}"
        if run_cmd(["git", "rev-parse", "--verify", cand], cwd=repo_dir, timeout=5).returncode == 0:
            return cand
    return "HEAD"


def check_mergeability(repo_dir: Path, base_ref: str, head_sha: str) -> Dict[str, Any]:
    """Run `git merge-tree --write-tree` to verify 0-conflict merge without touching working tree."""
    res = run_cmd(["git", "merge-tree", "--write-tree", base_ref, head_sha], cwd=repo_dir, timeout=30)
    if res.returncode == 0:
        return {
            "clean": True,
            "tree_sha": res.stdout.splitlines()[0].strip() if res.stdout else "",
            "conflicts": [],
        }
    conflicts = []
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        if "CONFLICT" in line:
            conflicts.append(line.strip())
    return {
        "clean": False,
        "tree_sha": "",
        "conflicts": conflicts or [res.stdout.strip() or res.stderr.strip()],
    }


def collect_diff_summary(
    repo_dir: Path,
    base_ref: str,
    head_sha: str,
    since_sha: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect changed file list, line counts, commit log, and optional round-delta."""
    numstat = run_cmd(["git", "diff", "--numstat", f"{base_ref}...{head_sha}"], cwd=repo_dir, timeout=20)
    namestatus = run_cmd(["git", "diff", "--name-status", f"{base_ref}...{head_sha}"], cwd=repo_dir, timeout=20)
    commits_res = run_cmd(
        ["git", "log", "--oneline", f"{base_ref}..{head_sha}"],
        cwd=repo_dir,
        timeout=15,
    )

    added_total = 0
    deleted_total = 0
    files: List[Dict[str, Any]] = []
    status_map: Dict[str, str] = {}
    for line in namestatus.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            status_map[parts[-1]] = parts[0]

    breakdown_counts = {
        "logic_files": 0, "logic_lines": 0,
        "test_files": 0, "test_lines": 0,
        "config_files": 0, "config_lines": 0,
        "docs_style_files": 0, "docs_style_lines": 0,
        "generated_files": 0,
    }

    for line in numstat.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            a_raw, d_raw, path_str = parts[0], parts[1], parts[2]
            a = int(a_raw) if a_raw.isdigit() else 0
            d = int(d_raw) if d_raw.isdigit() else 0
            added_total += a
            deleted_total += d
            cat = classify_diff_file(path_str)
            if cat == "generated":
                breakdown_counts["generated_files"] += 1
            else:
                breakdown_counts[f"{cat}_files"] += 1
                breakdown_counts[f"{cat}_lines"] += a + d
            files.append(
                {
                    "path": path_str,
                    "status": status_map.get(path_str, "M"),
                    "added": a,
                    "deleted": d,
                    "category": cat,
                }
            )

    delta_info: Optional[Dict[str, Any]] = None
    if since_sha:
        chk = run_cmd(["git", "rev-parse", "--verify", since_sha], cwd=repo_dir, timeout=5)
        if chk.returncode == 0:
            resolved_since = chk.stdout.strip()
            d_log = run_cmd(["git", "log", "--oneline", f"{resolved_since}..{head_sha}"], cwd=repo_dir, timeout=10)
            d_files = run_cmd(["git", "diff", "--name-status", f"{resolved_since}..{head_sha}"], cwd=repo_dir, timeout=10)
            delta_info = {
                "since_sha": since_sha,
                "commits": [l.strip() for l in d_log.stdout.splitlines() if l.strip()],
                "changed_files": [l.strip() for l in d_files.stdout.splitlines() if l.strip()],
            }

    return {
        "file_count": len(files),
        "added_lines": added_total,
        "deleted_lines": deleted_total,
        "breakdown": breakdown_counts,
        "commits": [l.strip() for l in commits_res.stdout.splitlines() if l.strip()],
        "files": files,
        "round_delta": delta_info,
    }


def extract_token_budgeted_diff(
    repo_dir: Path,
    base_ref: str,
    head_sha: str,
    since_sha: Optional[str] = None,
    max_lines: int = 300,
    files: Optional[List[str]] = None,
    stat_only: bool = False,
) -> str:
    """Return a bounded git diff (or incremental delta since `since_sha`) optimized for LLM context."""
    range_expr = f"{since_sha}..{head_sha}" if since_sha else f"{base_ref}...{head_sha}"
    if stat_only:
        cmd = ["git", "diff", "--stat", range_expr]
        if files:
            cmd.append("--")
            cmd.extend(files)
        res = run_cmd(cmd, cwd=repo_dir, timeout=20)
        return res.stdout.strip()

    skipped_generated: List[str] = []
    cmd = ["git", "diff", "-U3", range_expr]
    if files:
        cmd.append("--")
        cmd.extend(files)
    else:
        names_res = run_cmd(["git", "diff", "--name-only", range_expr], cwd=repo_dir, timeout=20)
        skipped_generated = [
            p.strip() for p in names_res.stdout.splitlines() if p.strip() and is_generated_path(p.strip())
        ]
        cmd.append("--")
        cmd.append(".")
        cmd.extend(DIFF_EXCLUDE_PATHSPECS)
    res = run_cmd(cmd, cwd=repo_dir, timeout=25)
    lines = res.stdout.splitlines()
    footer = ""
    if skipped_generated:
        footer = f"\n\n... [excluded {len(skipped_generated)} generated/lock file(s); pass --files <path> to inspect]"
    if len(lines) <= max_lines:
        return "\n".join(lines) + footer
    omitted = len(lines) - max_lines
    return "\n".join(lines[:max_lines]) + f"\n\n... [truncated {omitted} lines; pass --files <path> or increase --max-lines]" + footer


def _build_identity_leak_regex() -> Optional[re.Pattern]:
    terms = resolve_forbidden_identity_terms()
    if not terms:
        return None
    escaped = [re.escape(t) for t in terms if t]
    if not escaped:
        return None
    return re.compile(r"\b(?:" + "|".join(escaped) + r")\b", re.IGNORECASE)


def scan_hygiene_and_secrets(repo_dir: Path, base_ref: str, head_sha: str, files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Audit changed files for blacklisted internal paths, secrets, identity leaks, and non-blocking hygiene warnings."""
    blacklist_hits: List[str] = []
    warnings: List[str] = []
    for f in files:
        if f.get("status", "").startswith("D"):
            continue
        p = f["path"]
        norm_p = p.replace("\\", "/")
        if any(norm_p.startswith(pref) for pref in BLACKLIST_PREFIXES) or BLACKLIST_EXACT_OR_GLOB.search(norm_p):
            if not ENV_EXAMPLE_PATH_RE.search(norm_p):
                blacklist_hits.append(p)
        if norm_p.lower().endswith(ARCHIVE_MEDIA_EXTS):
            warnings.append(f"Large/archive binary file in PR: `{p}` (verify scope)")
        elif not is_generated_path(norm_p):
            sz_res = run_cmd(["git", "cat-file", "-s", f"{head_sha}:{p}"], cwd=repo_dir, timeout=5)
            if sz_res.returncode == 0 and sz_res.stdout.strip().isdigit():
                if int(sz_res.stdout.strip()) > 512 * 1024:
                    warnings.append(f"Large non-generated file >512KB: `{p}` ({int(sz_res.stdout.strip()) // 1024}KB)")
        if INTERNAL_DOC_PATH_RE.search(norm_p):
            warnings.append(f"Internal/estimation doc path modified: `{p}` (verify intentional)")

    identity_re = _build_identity_leak_regex()
    diff_res = run_cmd(["git", "diff", "-U0", f"{base_ref}...{head_sha}"], cwd=repo_dir, timeout=30)
    secret_hits: List[str] = []
    identity_hits: List[str] = []
    doc_leak_hits: List[str] = []

    current_file = ""
    current_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for raw_line in diff_res.stdout.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        m_h = hunk_re.match(raw_line)
        if m_h:
            current_line = int(m_h.group(1)) - 1
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current_line += 1
            body = raw_line[1:]
            if SECRET_LINE_RE.search(body):
                secret_hits.append(f"{current_file}:{current_line}")
            if identity_re and not IDENTITY_ALLOWED_FILES_RE.search(current_file) and identity_re.search(body):
                identity_hits.append(f"{current_file}:{current_line}")
            if current_file.lower().endswith((".md", ".txt")) and INTERNAL_DOC_LEAK_RE.search(body):
                doc_leak_hits.append(f"{current_file}:{current_line}")
        elif not raw_line.startswith("-"):
            current_line += 1

    if doc_leak_hits:
        warnings.append(f"Internal estimation/AI wording in doc lines: {', '.join(doc_leak_hits[:5])}")

    passed = not (blacklist_hits or secret_hits or identity_hits)
    return {
        "passed": passed,
        "blacklist_violations": blacklist_hits,
        "secret_leaks": secret_hits[:20],
        "identity_leaks": identity_hits[:20],
        "warnings": warnings[:20],
    }


def _sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def _decompose_composite_pm_script(script_body: str) -> Optional[List[str]]:
    """Decompose pure `npm/pnpm/yarn/bun run a && npm run b` chains into parallel sub-scripts."""
    if "&&" not in (script_body or "") or "||" in script_body or ";" in script_body:
        return None
    parts = [seg.strip() for seg in script_body.split("&&") if seg.strip()]
    sub_names: List[str] = []
    for seg in parts:
        m = re.fullmatch(r"(?:npm|pnpm|yarn|bun)\s+run\s+([A-Za-z0-9_:.-]+)", seg)
        if not m:
            return None
        sub_names.append(m.group(1))
    return sub_names if len(sub_names) >= 2 else None


def _format_pm_run_cmd(pm: str, script_key: str, base_ref_for_guards: Optional[str]) -> str:
    if script_key.endswith(":guard") and base_ref_for_guards:
        q_base = _sh_quote(base_ref_for_guards)
        if pm == "npm":
            return f"BASE_REF={q_base} npm run {script_key} -- {q_base}"
        return f"BASE_REF={q_base} {pm} run {script_key} {q_base}"
    return f"{pm} run {script_key}"


def _scoped_format_check_cmd(
    pm: str,
    script_key: str,
    script_body: str,
    worktree_dir: Path,
    changed_files: List[str],
    base_ref_for_guards: Optional[str],
) -> Optional[str]:
    if script_key == "format:check" and "prettier" in (script_body or "").lower() and changed_files:
        targets = [
            f
            for f in changed_files
            if not is_generated_path(f)
            and f.lower().endswith(PRETTIER_EXTS)
            and (worktree_dir / f).is_file()
        ][:120]
        if not targets:
            return None
        quoted = " ".join(_sh_quote(t) for t in targets)
        runner = "npx" if pm == "npm" else f"{pm} exec"
        return f"{runner} prettier --check {quoted}"
    return _format_pm_run_cmd(pm, script_key, base_ref_for_guards)


def discover_quality_commands(
    worktree_dir: Path,
    changed_files: List[str],
    explicit_cmds: Optional[List[str]] = None,
    skip_tests: bool = False,
    base_ref_for_guards: Optional[str] = None,
) -> List[Tuple[str, str]]:
    """
    Dynamically discover quality gate commands for ANY tech stack without hardcoding project names.
    Decomposes composite `quality`/`verify` chains into parallel sub-gates and passes `base_ref` to `*:guard` scripts.
    """
    if explicit_cmds:
        return [(f"custom_{i+1}", c) for i, c in enumerate(explicit_cmds)]

    cmds: List[Tuple[str, str]] = []

    # 1. Node / Frontend / Theme / Monorepo (`package.json`)
    pkg_file = worktree_dir / "package.json"
    if pkg_file.is_file():
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8"))
        except Exception:
            pkg = {}
        scripts: Dict[str, str] = pkg.get("scripts") or {}
        pm = "npm"
        if (worktree_dir / "pnpm-lock.yaml").exists():
            pm = "pnpm"
        elif (worktree_dir / "yarn.lock").exists():
            pm = "yarn"
        elif (worktree_dir / "bun.lockb").exists():
            pm = "bun"

        has_node_modules = (worktree_dir / "node_modules").exists()

        if has_node_modules and scripts:
            composite_key = "quality" if "quality" in scripts else ("verify" if ("verify" in scripts and "deploy" not in scripts["verify"]) else None)
            sub_keys = _decompose_composite_pm_script(scripts[composite_key]) if composite_key else None
            if sub_keys:
                for sk in sub_keys:
                    if sk in scripts:
                        cmd_str = _scoped_format_check_cmd(
                            pm, sk, scripts[sk], worktree_dir, changed_files, base_ref_for_guards
                        )
                        if cmd_str:
                            cmds.append((f"package:{sk}", cmd_str))
            elif composite_key:
                cmds.append((f"package:{composite_key}", _format_pm_run_cmd(pm, composite_key, base_ref_for_guards)))
            else:
                for key in ("lint", "lint:js", "lint:css", "typecheck", "type-check", "format:check", "theme:check"):
                    if key in scripts:
                        cmd_str = _scoped_format_check_cmd(
                            pm, key, scripts[key], worktree_dir, changed_files, base_ref_for_guards
                        )
                        if cmd_str:
                            cmds.append((f"package:{key}", cmd_str))
                for key in sorted(scripts.keys()):
                    if key.endswith(":guard"):
                        cmds.append((f"package:{key}", _format_pm_run_cmd(pm, key, base_ref_for_guards)))
                if not skip_tests and "test" in scripts and "no test specified" not in scripts["test"]:
                    cmds.append(("package:test", f"CI=1 {pm} test"))

    # 2. PHP (`composer.json` or changed `.php` files)
    composer_file = worktree_dir / "composer.json"
    changed_php = [f for f in changed_files if f.endswith((".php", ".phtml")) and (worktree_dir / f).is_file()]
    if changed_php and shutil.which("php"):
        quoted = " ".join(_sh_quote(f) for f in changed_php[:60])
        cmds.append(("php:syntax", f"for f in {quoted}; do php -l \"$f\" >/dev/null || exit 1; done"))
    if composer_file.is_file() and (worktree_dir / "vendor").exists():
        try:
            comp = json.loads(composer_file.read_text(encoding="utf-8"))
        except Exception:
            comp = {}
        c_scripts: Dict[str, Any] = comp.get("scripts") or {}
        for key in ("lint", "phpcs", "phpstan", "stan"):
            if key in c_scripts:
                cmds.append((f"composer:{key}", f"composer run-script {key}"))
        if not skip_tests and "test" in c_scripts:
            cmds.append(("composer:test", "composer run-script test"))

    # 3. Python (`pyproject.toml` / `requirements.txt` / changed `.py` files)
    changed_py = [f for f in changed_files if f.endswith(".py") and (worktree_dir / f).is_file()]
    if changed_py:
        quoted_py = " ".join(_sh_quote(f) for f in changed_py[:80])
        cmds.append(("python:py_compile", f"{_sh_quote(sys.executable)} -m py_compile {quoted_py}"))
        if shutil.which("ruff"):
            cmds.append(("python:ruff", f"ruff check {quoted_py}"))

    # 4. Optional sibling `process-task` template syntax linter (Liquid / Stencil)
    pt_root = resolve_process_task_root()
    if pt_root:
        tpl_linter = pt_root / "scripts" / "syntax" / "lint_template_syntax.py"
        changed_tpl = [f for f in changed_files if f.endswith((".liquid", ".html")) and (worktree_dir / f).is_file()]
        if tpl_linter.is_file() and changed_tpl:
            quoted_tpl = " ".join(_sh_quote(f) for f in changed_tpl[:80])
            cmds.append(("syntax:templates", f"{_sh_quote(sys.executable)} {_sh_quote(str(tpl_linter))} --repo . {quoted_tpl}"))

    return cmds


_REPORTED_FILE_EXT_RE = re.compile(r"[A-Za-z0-9_./-]+\.(?:liquid|php|phtml|js|jsx|ts|tsx|css|scss|vue|py)")


def _exec_single_gate(
    label: str,
    shell_cmd: str,
    wt_dir: Path,
    env: dict,
    changed_paths: Optional[List[str]] = None,
    gate_cwd: Optional[str] = None,
    gate_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    c_start = time.time()
    exec_cwd = (wt_dir / gate_cwd).resolve() if gate_cwd else wt_dir
    if not str(exec_cwd).startswith(str(wt_dir.resolve())):
        exec_cwd = wt_dir
    exec_env = env
    if gate_env:
        exec_env = {**env, **{str(k): str(v) for k, v in gate_env.items() if k and v is not None}}
    bash_bin = shutil.which("bash")
    if bash_bin:
        run_args: Any = [bash_bin, "-c", shell_cmd]
        use_shell = False
    elif sys.platform.startswith("win"):
        run_args = shell_cmd
        use_shell = True
    else:
        run_args = [shutil.which("sh") or "/bin/sh", "-c", shell_cmd]
        use_shell = False
    proc = subprocess.run(
        run_args,
        cwd=str(exec_cwd),
        capture_output=True,
        text=True,
        timeout=180,
        env=exec_env,
        shell=use_shell,
    )
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    passed = proc.returncode == 0
    legacy_only_warning = False

    # Brownfield attribution: if a full-repo file linter fails exclusively on untouched legacy files, downgrade to warning
    if not passed and changed_paths and any(k in label for k in ("theme:check", "phpcs", "phpstan", "format:check")):
        mentioned_files = _REPORTED_FILE_EXT_RE.findall(combined)
        if mentioned_files:
            touches_mr = any(
                (cp in combined) or (Path(cp).name in combined)
                for cp in changed_paths
            )
            if not touches_mr:
                passed = True
                legacy_only_warning = True

    tail = ""
    if not passed:
        tail = mask_secrets(combined[-1200:])
    elif legacy_only_warning:
        tail = "[LEGACY_ONLY_WARN] 0 offenses in MR-modified files (untouched legacy offenses ignored)."

    return {
        "name": label,
        "command": shell_cmd,
        "passed": passed,
        "legacy_only_warning": legacy_only_warning,
        "exit_code": proc.returncode,
        "duration_sec": round(time.time() - c_start, 2),
        "output_tail": tail,
    }


def _is_workspace_monorepo(worktree_dir: Path) -> bool:
    if (worktree_dir / "pnpm-workspace.yaml").is_file():
        return True
    pkg_file = worktree_dir / "package.json"
    if pkg_file.is_file():
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8"))
            if pkg.get("workspaces"):
                return True
        except Exception:
            pass
    return False


def _symlink_workspace_node_modules(repo_dir: Path, wt_dir: Path) -> None:
    src_root_nm = repo_dir / "node_modules"
    dst_root_nm = wt_dir / "node_modules"
    if src_root_nm.is_dir() and not dst_root_nm.exists():
        try:
            dst_root_nm.symlink_to(src_root_nm)
        except Exception:
            pass
    if not _is_workspace_monorepo(wt_dir):
        return
    for pattern in ("*/node_modules", "*/*/node_modules"):
        for src_nm in repo_dir.glob(pattern):
            rel = src_nm.relative_to(repo_dir)
            if "node_modules" in rel.parts[:-1]:
                continue
            pkg_parent = wt_dir / rel.parent
            dst_nm = wt_dir / rel
            if src_nm.is_dir() and pkg_parent.is_dir() and not dst_nm.exists():
                try:
                    dst_nm.symlink_to(src_nm)
                except Exception:
                    pass


def _prepare_worktree_deps(
    repo_dir: Path,
    wt_dir: Path,
    changed_files: List[str],
    env: dict,
    ignore_scripts: bool = False,
) -> None:
    for dep_name in ("vendor", ".venv"):
        src_dep = repo_dir / dep_name
        dst_dep = wt_dir / dep_name
        if src_dep.is_dir() and not dst_dep.exists():
            try:
                dst_dep.symlink_to(src_dep)
            except Exception:
                pass

    uses_pnpm = (wt_dir / "pnpm-workspace.yaml").is_file() or (wt_dir / "pnpm-lock.yaml").is_file()
    pnpm_bin = shutil.which("pnpm", path=env.get("PATH"))
    if uses_pnpm and pnpm_bin:
        for flag in ("--prefer-offline", "--offline"):
            cmd_args = [pnpm_bin, "install", "--frozen-lockfile"]
            if ignore_scripts:
                cmd_args.append("--ignore-scripts")
            cmd_args.append(flag)
            res = run_cmd(
                cmd_args,
                cwd=wt_dir,
                timeout=120,
                env=env,
            )
            if res.returncode == 0:
                return

    _symlink_workspace_node_modules(repo_dir, wt_dir)


_SAFE_GATE_ENV_ALLOWLIST = {
    "path", "home", "user", "logname", "shell", "lang", "lc_all", "lc_ctype", "tz", "term",
    "tmpdir", "tmp", "temp", "xdg_cache_home", "xdg_config_home", "xdg_data_home",
    "systemroot", "comspec", "pathext", "windir", "userprofile", "appdata", "localappdata",
    "homedrive", "homepath", "programfiles", "programfiles(x86)", "processor_architecture",
    "nvm_dir", "fnm_dir", "volta_home", "asdf_dir", "asdf_data_dir", "pnpm_home", "corepack_home",
    "gopath", "goroot", "cargo_home", "rustup_home", "virtual_env", "pyenv_root",
    "java_home", "composer_home", "node_options", "node_env", "force_color", "no_color",
    "ci", "database_url_test", "test_database_url",
}

_UNTRUSTED_EXEC_EXACT_BASENAMES = {
    "package.json", "composer.json", "pyproject.toml", "setup.py", "setup.cfg",
    "makefile", "gnumakefile", "justfile", "taskfile.yml", "taskfile.yaml",
    "rakefile", "gemfile", "cargo.toml", "build.gradle", "build.gradle.kts", "pom.xml",
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "pnpm-workspace.yaml",
    "turbo.json", ".gitlab-ci.yml",
}

_UNTRUSTED_EXEC_BASENAME_GLOBS = (
    "jest.config.*", "vitest.config.*", "playwright.config.*", "cypress.config.*",
    "eslint.config.*", ".eslintrc.*", "prettier.config.*", "vite.config.*",
    "webpack.config.*", "next.config.*", "nuxt.config.*", "babel.config.*",
    "rollup.config.*", "tsup.config.*", "dockerfile*", "docker-compose*.yml", "docker-compose*.yaml",
)

_UNTRUSTED_EXEC_PATH_GLOBS = (
    ".husky/*", "*/.husky/*", ".githooks/*", "*/.githooks/*", ".github/workflows/*", "*/.github/workflows/*",
)


def build_sanitized_gate_env(
    base_env: Optional[Dict[str, str]] = None,
    gate_env_overrides: Optional[Dict[str, Any]] = None,
    node_bin_dir: Optional[Path] = None,
    ignore_scripts: bool = False,
) -> Dict[str, str]:
    """Build a scrubbed subprocess environment using an explicit allowlist (strips host tokens/secrets)."""
    src = base_env if base_env is not None else os.environ
    env: Dict[str, str] = {}
    for k, v in src.items():
        if k.lower() in _SAFE_GATE_ENV_ALLOWLIST and v is not None:
            env[k] = str(v)
    env.setdefault("CI", "1")
    if ignore_scripts:
        env["npm_config_ignore_scripts"] = "true"
    for ek, ev in (gate_env_overrides or {}).items():
        if ek and ev is not None:
            env[str(ek)] = str(ev)
    if node_bin_dir:
        env["PATH"] = f"{node_bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return env


def detect_untrusted_execution_changes(
    changed_paths: List[str],
    diff_risk_result: Optional[Dict[str, Any]] = None,
    trust_mode: str = "balanced",
) -> Dict[str, Any]:
    """
    Detect MR edits that execute code during install/build/test gates:
    - `balanced` (default for internal repos): pauses ONLY on added `preinstall`/`postinstall` lifecycle scripts
    - `strict`: pauses on any manifest, lock/config, CI, or build/test tooling edit
    """
    mode = "strict" if str(trust_mode).strip().lower() == "strict" else "balanced"
    lifecycle = any(
        f.get("rule") == "PKG_LIFECYCLE_SCRIPT_ADDED"
        for f in ((diff_risk_result or {}).get("findings") or [])
    )
    triggered_files: List[str] = []
    for raw_p in changed_paths:
        norm = raw_p.replace("\\", "/").lstrip("./")
        low_norm = norm.lower()
        base = Path(low_norm).name
        is_hit = (
            base in _UNTRUSTED_EXEC_EXACT_BASENAMES
            or any(fnmatch.fnmatch(base, pat) for pat in _UNTRUSTED_EXEC_BASENAME_GLOBS)
            or any(fnmatch.fnmatch(low_norm, pat) for pat in _UNTRUSTED_EXEC_PATH_GLOBS)
        )
        if is_hit and norm not in triggered_files:
            triggered_files.append(norm)
    triggered = (lifecycle or bool(triggered_files)) if mode == "strict" else lifecycle
    return {
        "trust_mode": mode,
        "triggered": triggered,
        "triggered_files": triggered_files,
        "lifecycle_script_detected": lifecycle,
    }


_SAFE_TEST_ENV_NAME_RE = re.compile(r"^\.env\.(?:test|local)(?:\.[A-Za-z0-9_-]+)?$")


def _stage_safe_test_env_files(repo_dir: Path, wt_dir: Path, test_env_files: List[object]) -> None:
    """Copy explicitly configured local/test env files into detached worktree (never bare `.env` or prod)."""
    for raw_rel in test_env_files or []:
        rel_str = str(raw_rel or "").replace("\\", "/").strip()
        if not rel_str or rel_str.startswith("/") or ".." in Path(rel_str).parts:
            continue
        base = Path(rel_str).name
        if not _SAFE_TEST_ENV_NAME_RE.match(base) or any(tok in rel_str.lower() for tok in ("prod", "live", "staging")):
            continue
        src = repo_dir / rel_str
        dst = wt_dir / rel_str
        if src.is_file() and not dst.exists():
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            except Exception:
                pass


def _select_targeted_gates(
    review_cfg: Dict[str, Any],
    changed_paths: List[str],
    wt_dir: Path,
) -> List[Tuple[str, str, Optional[str], Optional[Dict[str, str]]]]:
    out: List[Tuple[str, str, Optional[str], Optional[Dict[str, str]]]] = []
    for idx, entry in enumerate(review_cfg.get("targeted_gates") or []):
        if not isinstance(entry, dict):
            continue
        cmd = str(entry.get("command") or "").strip()
        if not cmd:
            continue
        globs = entry.get("path_glob") or []
        if isinstance(globs, str):
            globs = [globs]
        globs = [str(g).strip() for g in globs if str(g).strip()]
        if globs and not any(_path_matches(cp, globs) for cp in changed_paths):
            continue
        cwd_rel = str(entry.get("cwd") or "").strip() or None
        if cwd_rel and not (wt_dir / cwd_rel).is_dir():
            continue
        g_env = entry.get("env") if isinstance(entry.get("env"), dict) else None
        name = str(entry.get("name") or f"security_{idx + 1}").strip()
        out.append((f"targeted:{name}", cmd, cwd_rel, g_env))
    return out


def run_worktree_verification(
    repo_dir: Path,
    head_sha: str,
    base_ref: str,
    iid: Optional[int] = None,
    since_sha: Optional[str] = None,
    explicit_cmds: Optional[List[str]] = None,
    skip_tests: bool = False,
    receipt_path: Optional[Path] = None,
    declared_file_scope: Optional[List[str]] = None,
    static_only: bool = False,
    allow_untrusted_scripts: bool = False,
) -> Dict[str, Any]:
    """
    Execute complete isolated verification on `head_sha` vs `base_ref`:
    1. Mergeability (`git merge-tree`)
    2. Diff stats & optional round delta (`since_sha..head_sha`)
    3. Staging blacklist, secret & optional identity leak scan
    4. Pre-flight static diff risk scan & cross-feature context radar (before any MR code executes)
    5. Untrusted manifest/script safety gate + stack-detected & targeted quality commands in detached worktree
    """
    t0 = time.time()
    review_cfg = resolve_review_settings(repo_dir)
    merge_info = check_mergeability(repo_dir, base_ref, head_sha)
    diff_info = collect_diff_summary(repo_dir, base_ref, head_sha, since_sha=since_sha)
    hygiene_info = scan_hygiene_and_secrets(repo_dir, base_ref, head_sha, diff_info["files"])

    changed_paths = [
        f["path"] for f in diff_info["files"] if not str(f.get("status", "")).startswith("D")
    ]

    detected_stacks = detect_repo_stack(repo_dir)
    diff_risk_result: Optional[Dict[str, Any]] = None
    context_radar_result: Optional[Dict[str, Any]] = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pre_pool:
        dr_future = pre_pool.submit(scan_diff_risks, repo_dir, base_ref, head_sha, detected_stacks, review_cfg)
        cr_future = pre_pool.submit(scan_context_radar, repo_dir, base_ref, head_sha, changed_paths)
        diff_risk_result = dr_future.result()
        context_radar_result = cr_future.result()

    trust_mode = str(review_cfg.get("execution_trust_mode") or "balanced").strip().lower()
    if trust_mode not in ("balanced", "strict"):
        trust_mode = "balanced"
    ignore_scripts = trust_mode == "strict"

    untrusted_exec = detect_untrusted_execution_changes(changed_paths, diff_risk_result, trust_mode=trust_mode)
    quality_results: List[Dict[str, Any]] = []
    node_bin_dir: Optional[Path] = None

    if static_only:
        execution_gate: Dict[str, Any] = {
            "status": "STATIC_ONLY",
            "trust_mode": trust_mode,
            "reason": "Skipped install/build/test gates via --static-only.",
            "triggered_files": untrusted_exec["triggered_files"],
            "lifecycle_script_detected": untrusted_exec["lifecycle_script_detected"],
            "env_scrubbed": True,
            "ignore_scripts": ignore_scripts,
        }
    elif untrusted_exec["triggered"] and not allow_untrusted_scripts and not explicit_cmds:
        files_preview = ", ".join(untrusted_exec["triggered_files"][:8]) or "package lifecycle script"
        execution_gate = {
            "status": "PAUSED",
            "trust_mode": trust_mode,
            "reason": (
                f"MR modifies build/manifest/tooling file(s): {files_preview} — skipped install/build/test "
                "for reviewer safety. Audit the diff, then re-run with `--allow-untrusted-scripts` if safe."
            ),
            "triggered_files": untrusted_exec["triggered_files"],
            "lifecycle_script_detected": untrusted_exec["lifecycle_script_detected"],
            "env_scrubbed": True,
            "ignore_scripts": ignore_scripts,
        }
    else:
        wt_prefix = f"cr-wt-{repo_dir.name}-mr{iid or 'x'}-"
        wt_dir = Path(tempfile.mkdtemp(prefix=wt_prefix))
        wt_dir.rmdir()
        try:
            add_res = run_cmd(
                ["git", "worktree", "add", "--detach", str(wt_dir), head_sha],
                cwd=repo_dir,
                timeout=30,
            )
            if add_res.returncode != 0:
                raise RuntimeError(f"git worktree add failed: {add_res.stderr.strip()}")

            node_bin_dir = resolve_node_bin_dir(wt_dir)
            env = build_sanitized_gate_env(
                gate_env_overrides=review_cfg.get("gate_env_overrides"),
                node_bin_dir=node_bin_dir,
                ignore_scripts=ignore_scripts,
            )

            _prepare_worktree_deps(repo_dir, wt_dir, changed_paths, env, ignore_scripts=ignore_scripts)
            _stage_safe_test_env_files(repo_dir, wt_dir, list(review_cfg.get("test_env_files") or []))

            targeted_specs = [] if (explicit_cmds or skip_tests) else _select_targeted_gates(review_cfg, changed_paths, wt_dir)
            skip_generic_tests = skip_tests or (bool(targeted_specs) and bool(review_cfg.get("prefer_targeted_tests")))

            base_cmds = discover_quality_commands(
                wt_dir,
                changed_paths,
                explicit_cmds=explicit_cmds,
                skip_tests=skip_generic_tests,
                base_ref_for_guards=base_ref,
            )
            gate_specs: List[Tuple[str, str, Optional[str], Optional[Dict[str, str]]]] = [
                (lbl, cmd, None, None) for lbl, cmd in base_cmds
            ] + targeted_specs

            clean_target = base_ref[len("origin/"):] if base_ref.startswith("origin/") else base_ref
            env["BASE_REF"] = base_ref
            env["GIT_BASE_REF"] = base_ref
            env["CI_MERGE_REQUEST_TARGET_BRANCH_NAME"] = clean_target
            env["GITHUB_BASE_REF"] = clean_target

            if gate_specs:
                max_workers = min(6, max(1, len(gate_specs)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    gate_futures = [
                        pool.submit(_exec_single_gate, lbl, cmd, wt_dir, env, changed_paths, g_cwd, g_env)
                        for lbl, cmd, g_cwd, g_env in gate_specs
                    ]
                    quality_results = [gf.result() for gf in gate_futures]
        finally:
            run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo_dir, timeout=20)
            if wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)
            run_cmd(["git", "worktree", "prune"], cwd=repo_dir, timeout=10)

        execution_gate = {
            "status": "RAN",
            "trust_mode": trust_mode,
            "reason": "",
            "triggered_files": untrusted_exec["triggered_files"],
            "lifecycle_script_detected": untrusted_exec["lifecycle_script_detected"],
            "allow_untrusted_scripts": allow_untrusted_scripts,
            "env_scrubbed": True,
            "ignore_scripts": ignore_scripts,
        }

    all_quality_pass = all(r["passed"] for r in quality_results)

    ui_files = detect_ui_files(changed_paths, review_cfg.get("ui_path_patterns") or [])  # type: ignore[arg-type]
    ui_affecting = bool(ui_files)

    added_blob = ""
    removed_blob = ""
    try:
        added_hunks, removed_hunks = extract_diff_hunks(repo_dir, base_ref, head_sha)
        added_blob = "\n".join(txt for lines in added_hunks.values() for _, txt in lines)
        removed_blob = "\n".join(txt for lines in removed_hunks.values() for _, txt in lines)
    except Exception:
        added_blob = ""
        removed_blob = ""
    adversarial_probes = select_adversarial_probes(changed_paths, added_blob)
    risk_info = classify_risk_surfaces(
        changed_paths,
        added_blob=added_blob,
        removed_blob=removed_blob,
        critical_path_patterns=review_cfg.get("critical_path_patterns"),  # type: ignore[arg-type]
        security_profile=str(review_cfg.get("security_profile") or "standard"),
    )

    if declared_file_scope:
        drift_paths = detect_scope_drift(changed_paths, declared_file_scope)
        if drift_paths:
            if diff_risk_result is None:
                diff_risk_result = {
                    "engine": "standalone-fallback",
                    "passed": True,
                    "critical_count": 0,
                    "warn_count": 0,
                    "findings": [],
                }
            dr_findings = list(diff_risk_result.get("findings") or [])
            for dp in drift_paths[:20]:
                dr_findings.append(
                    {
                        "rule": "SCOPE_DRIFT",
                        "severity": "WARN",
                        "file": dp,
                        "line": 0,
                        "snippet": "",
                        "message": "Changed path outside declared File Scope; confirm scope or split MR.",
                    }
                )
            diff_risk_result["findings"] = dr_findings
            diff_risk_result["warn_count"] = int(diff_risk_result.get("warn_count") or 0) + len(drift_paths[:20])

    bd = diff_info.get("breakdown") or {}
    if bd.get("logic_lines", 0) >= 50 and bd.get("test_files", 0) == 0 and _repo_has_test_suite(repo_dir, base_ref):
        if diff_risk_result is None:
            diff_risk_result = {
                "engine": "standalone-fallback",
                "passed": True,
                "critical_count": 0,
                "warn_count": 0,
                "findings": [],
            }
        dr_findings = list(diff_risk_result.get("findings") or [])
        dr_findings.append(
            {
                "rule": "NO_TEST_DELTA_ON_LOGIC_CHANGE",
                "severity": "WARN",
                "file": "(PR diff)",
                "line": 0,
                "snippet": "",
                "message": (
                    f"{bd['logic_lines']} logic line(s) changed across {bd['logic_files']} file(s) "
                    "with 0 test file changes in a repo that has tests; verify unit/regression test coverage."
                ),
            }
        )
        diff_risk_result["findings"] = dr_findings
        diff_risk_result["warn_count"] = int(diff_risk_result.get("warn_count") or 0) + 1

    diff_risk_pass = bool(diff_risk_result["passed"]) if diff_risk_result else True
    overall_pass = bool(merge_info["clean"] and hygiene_info["passed"] and diff_risk_pass and all_quality_pass)
    if execution_gate.get("status") == "PAUSED":
        overall_pass = False

    receipt = {
        "overall_pass": overall_pass,
        "repo_dir": str(repo_dir),
        "base_ref": base_ref,
        "head_sha": head_sha,
        "short_sha": head_sha[:7],
        "duration_sec": round(time.time() - t0, 2),
        "node_bin_dir": str(node_bin_dir) if node_bin_dir else None,
        "ui_affecting": ui_affecting,
        "ui_files": ui_files[:20],
        **risk_info,
        "execution_gate": execution_gate,
        "mergeability": merge_info,
        "diff": diff_info,
        "hygiene": hygiene_info,
        "diff_risk_scan": diff_risk_result,
        "context_radar": context_radar_result,
        "adversarial_probes": adversarial_probes,
        "quality_gates": quality_results,
    }
    receipt["verification_block"] = render_verification_block(receipt)

    if receipt_path:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(mask_obj(receipt), indent=2, ensure_ascii=False), encoding="utf-8")

    return receipt
