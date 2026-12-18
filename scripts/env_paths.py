#!/usr/bin/env python3
"""
Portable Environment & Path Resolver (`scripts/env_paths.py`).

Resolves skill siblings (`process-task`), `task-sync-tool`, workspace roots,
credentials directories, browser binaries/profiles, and optional `forbidden_identity_terms`
dynamically on ANY machine (Linux / macOS / Windows) with ZERO hardcoded usernames or hosts.

Resolution priority (highest first):
1. Explicit CLI arguments
2. Environment variables (`CR_WORKSPACES_ROOTS` / `CR_WORKSPACES_ROOT`, `TASK_SYNC_ROOT`, `CR_PROCESS_TASK_ROOT`,
   `CR_CREDENTIALS_DIR`, `CR_BROWSER_PROFILE_DIR`, `CR_DEFAULT_GITLAB_URL` / `CR_GITLAB_URL`, `CHROME_BIN`,
   `CR_FORBIDDEN_IDENTITY_TERMS`)
3. Machine-local untracked `config/local.json` (copy from `config/local.example.json`)
4. Automatic relative discovery (Gemini default, plus Claude Code / Codex CLI / `.agents` skill dirs,
   `task-sync-tool/config.json`, and `Path.cwd()` parent)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Dict, List, Optional
import urllib.parse

SKILL_ROOT = Path(__file__).resolve().parent.parent
LOCAL_CONFIG_FILE = SKILL_ROOT / "config" / "local.json"


def load_local_config() -> Dict[str, object]:
    if LOCAL_CONFIG_FILE.is_file():
        try:
            data = json.loads(LOCAL_CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _expand(p: str) -> Optional[Path]:
    raw = (p or "").strip()
    if not raw:
        return None
    return Path(os.path.expandvars(raw)).expanduser()


def resolve_process_task_root() -> Optional[Path]:
    """Locate sibling/installed `process-task` skill across Gemini (default), Claude Code, Codex, and `.agents`."""
    cfg = load_local_config()
    home = Path.home()
    cwd = Path.cwd()
    claude_cfg = _expand(os.environ.get("CLAUDE_CONFIG_DIR", ""))
    codex_home = _expand(os.environ.get("CODEX_HOME", ""))
    candidates: List[Optional[Path]] = [
        _expand(os.environ.get("CR_PROCESS_TASK_ROOT", "")),
        _expand(str(cfg.get("process_task_root") or "")),
        SKILL_ROOT.parent / "process-task",
        # Gemini / Antigravity default locations
        home / ".gemini" / "config" / "skills" / "process-task",
        home / ".gemini" / "skills" / "process-task",
        # Claude Code locations
        (claude_cfg / "skills" / "process-task") if claude_cfg else None,
        home / ".claude" / "skills" / "process-task",
        # OpenAI Codex CLI & cross-agent `.agents` locations
        (codex_home / "skills" / "process-task") if codex_home else None,
        home / ".codex" / "skills" / "process-task",
        home / ".agents" / "skills" / "process-task",
        home / ".config" / "agents" / "skills" / "process-task",
        # Project-local skill folders
        cwd / ".gemini" / "skills" / "process-task",
        cwd / ".claude" / "skills" / "process-task",
        cwd / ".codex" / "skills" / "process-task",
        cwd / ".agents" / "skills" / "process-task",
    ]
    for c in candidates:
        if c and c.is_dir() and (c / "scripts").is_dir():
            return c.resolve()
    return None


def resolve_workspaces_roots(explicit_root: Optional[str] = None) -> List[Path]:
    """Return ordered list of existing workspace root directories containing git repos."""
    roots: List[Path] = []

    def _add(p: Optional[Path]) -> None:
        if not p:
            return
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        if rp.is_dir() and rp not in roots:
            roots.append(rp)

    if explicit_root:
        _add(_expand(explicit_root))

    env_roots = (
        os.environ.get("CR_WORKSPACES_ROOTS")
        or os.environ.get("CR_WORKSPACES_ROOT")
        or os.environ.get("PT_WORKSPACES_ROOT")
        or ""
    )
    for part in env_roots.split(os.pathsep):
        _add(_expand(part))

    cfg = load_local_config()
    raw_cfg_roots = cfg.get("workspaces_roots") or []
    if isinstance(raw_cfg_roots, list):
        for item in raw_cfg_roots:
            _add(_expand(str(item)))

    # Also inherit `workspaces_roots` from sibling `process-task/config/local.json` if present
    pt_root = resolve_process_task_root()
    if pt_root:
        pt_local = pt_root / "config" / "local.json"
        if pt_local.is_file():
            try:
                pt_cfg = json.loads(pt_local.read_text(encoding="utf-8"))
                for item in (pt_cfg.get("workspaces_roots") or []):
                    _add(_expand(str(item)))
            except Exception:
                pass

    # Infer from current git repo parent or cwd
    cwd = Path.cwd()
    _add(cwd.parent)
    _add(cwd)

    # Standard developer workspace conventions (added only if they actually exist on this machine)
    for standard in (
        Path.home() / "work",
        Path.home() / "projects",
        Path.home() / "workspace",
        Path.home() / "code",
        Path.home() / "dev",
        Path("/var/www/html"),
    ):
        _add(standard)

    return roots


def resolve_task_sync_root() -> Optional[Path]:
    """Locate `task-sync-tool` installation dynamically across env, config, and workspace roots."""
    cfg = load_local_config()
    direct_candidates: List[Optional[Path]] = [
        _expand(os.environ.get("TASK_SYNC_ROOT", "")),
        _expand(str(cfg.get("task_sync_root") or "")),
    ]
    for c in direct_candidates:
        if c and (c / "task_sync.py").is_file():
            return c.resolve()

    for bin_name in ("task-sync.py", "task_sync.py"):
        found = shutil.which(bin_name)
        if found:
            parent = Path(found).resolve().parent
            if (parent / "task_sync.py").is_file():
                return parent

    for root in resolve_workspaces_roots():
        for folder_name in ("task-sync-tool", "task-sync"):
            cand = root / folder_name
            if (cand / "task_sync.py").is_file():
                return cand.resolve()

    return None


def load_task_sync_config() -> dict:
    ts_root = resolve_task_sync_root()
    if not ts_root:
        return {}
    cfg_file = ts_root / "config.json"
    if cfg_file.is_file():
        try:
            return json.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def resolve_credentials_dir(provider: Optional[str] = None) -> Optional[Path]:
    """Locate central credentials directory (optionally scoped to a provider subdir)."""
    cfg = load_local_config()
    ts_cfg = load_task_sync_config()

    base_candidates: List[Optional[Path]] = [
        _expand(os.environ.get("CR_CREDENTIALS_DIR", "")),
        _expand(str(cfg.get("credentials_dir") or "")),
        _expand(str(ts_cfg.get("credentials_dir") or "")),
    ]
    for ws in resolve_workspaces_roots():
        base_candidates.append(ws / "credentials")
    base_candidates.append(Path.home() / ".config" / "pr-code-review" / "credentials")

    for base in base_candidates:
        if not base or not base.is_dir():
            continue
        if provider:
            sub = base / provider
            if sub.is_dir():
                return sub.resolve()
        else:
            return base.resolve()
    return None


def resolve_forbidden_identity_terms() -> List[str]:
    """
    Load optional agency/internal confidentiality terms from `config/local.json`,
    env `CR_FORBIDDEN_IDENTITY_TERMS` (comma-separated), or sibling `process-task/config/local.json`.
    Never hardcodes organization-specific names in tracked skill code.
    """
    terms: List[str] = []

    env_val = (os.environ.get("CR_FORBIDDEN_IDENTITY_TERMS") or "").strip()
    if env_val:
        terms.extend(t.strip() for t in env_val.split(",") if t.strip())

    cfg = load_local_config()
    raw = cfg.get("forbidden_identity_terms") or []
    if isinstance(raw, list):
        terms.extend(str(t).strip() for t in raw if str(t).strip())

    pt_root = resolve_process_task_root()
    if pt_root:
        pt_local = pt_root / "config" / "local.json"
        if pt_local.is_file():
            try:
                pt_cfg = json.loads(pt_local.read_text(encoding="utf-8"))
                for t in (pt_cfg.get("forbidden_identity_terms") or []):
                    s = str(t).strip()
                    if s:
                        terms.append(s)
            except Exception:
                pass

    seen = set()
    out: List[str] = []
    for t in terms:
        k = t.lower()
        if k not in seen:
            seen.add(k)
            out.append(t)
    return out


DEFAULT_UI_PATH_PATTERNS: List[str] = [
    "*.css", "*.scss", "*.sass", "*.less", "*.html", "*.htm", "*.vue", "*.svelte",
    "*.jsx", "*.tsx", "*.liquid", "*.twig", "*.blade.php", "*.erb", "*.hbs", "*.njk",
    "*.phtml", "*.astro", "*/templates/*", "*/components/*", "*/views/*",
]

DEFAULT_CRITICAL_PATH_PATTERNS: List[str] = [
    "**/auth/**",
    "**/guards/**",
    "**/policy/**",
    "**/policies/**",
    "**/route-policies*",
    "**/payments/**",
    "**/payment/**",
    "**/billing/**",
    "**/checkout/**",
    "**/webhook*",
    "**/withdraw*",
    "**/payout*",
    "**/ledger/**",
    "**/storage/**",
    "**/upload*",
    "**/migrations/**",
    "*.sql",
    "**/sst.config.*",
    "**/infra/**",
    "**/ops/iam/**",
    "**/*iam*policy*.json",
    "**/wrangler.*",
    "**/cloudflare/**",
    "**/next.config.*",
    "**/sanitize*",
    "**/content/src/html*",
    "**/crypto*",
    "**/rate-limit*",
    "**/rate_limit*",
    "**/.gitlab-ci.yml",
    "**/.github/workflows/**",
]

REVIEW_SETTING_DEFAULTS: Dict[str, object] = {
    "comment_language": "",
    "default_pr_provider": "gitlab",
    "default_tracker": "clickup",
    "tracker_max_lines": 15,
    "clickup_max_lines": 15,
    "must_fix_soft_cap": 5,
    "recurring_window_days": 14,
    "recurring_threshold": 2,
    "ui_path_patterns": DEFAULT_UI_PATH_PATTERNS,
    "builtin_rule_packs": "auto",
    "generated_artifact_patterns": [],
    "production_origins": [],
    "risk_rule_packs": [],
    "extra_pre_dev_statuses": [],
    "mr_dedicate_markers": [],
    "security_profile": "standard",
    "execution_trust_mode": "balanced",
    "critical_path_patterns": DEFAULT_CRITICAL_PATH_PATTERNS,
    "targeted_gates": [],
    "prefer_targeted_tests": False,
    "test_env_files": [],
    "gate_env_overrides": {},
}


def find_repo_review_policy_file(repo_dir: Optional[Path] = None) -> Optional[Path]:
    """Locate optional per-repo or workspace-parent review policy JSON (`.cr.json` or `tasks/review-policy.json`)."""
    if not repo_dir:
        return None
    base = Path(repo_dir).expanduser().resolve()
    candidates = [
        base / ".cr.json",
        base / "tasks" / "review-policy.json",
    ]
    if base.parent != base:
        candidates.append(base.parent / "tasks" / "review-policy.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def load_repo_review_policy(repo_dir: Optional[Path] = None) -> Dict[str, object]:
    """Load optional per-repo/workspace review policy JSON (supports `{\"review\": {...}}` or direct keys)."""
    policy_file = find_repo_review_policy_file(repo_dir)
    if not policy_file:
        return {}
    try:
        data = json.loads(policy_file.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    nested = data.get("review")
    return nested if isinstance(nested, dict) else data


def _merge_rule_packs(local_packs: object, repo_packs: object) -> List[object]:
    """Merge rule pack dicts by `id` (repo overrides local on same id while preserving order)."""
    merged: Dict[str, object] = {}
    order: List[str] = []
    anon_idx = 0
    for pack in list(local_packs if isinstance(local_packs, list) else []) + list(
        repo_packs if isinstance(repo_packs, list) else []
    ):
        if isinstance(pack, dict) and pack.get("id"):
            rid = str(pack["id"])
        else:
            rid = f"__anon_{anon_idx}"
            anon_idx += 1
        if rid not in merged:
            order.append(rid)
        merged[rid] = pack
    return [merged[k] for k in order]


def resolve_review_settings(repo_dir: Optional[Path] = None) -> Dict[str, object]:
    """
    Merge reviewer policy knobs from `config/local.json` and optional repo/workspace policy
    (`.cr.json` / `tasks/review-policy.json`) over generic defaults.
    Env overrides: `CR_COMMENT_LANGUAGE`, `CR_CLICKUP_MAX_LINES`, `CR_MUST_FIX_SOFT_CAP`.
    """
    out: Dict[str, object] = {
        k: (list(v) if isinstance(v, list) else (dict(v) if isinstance(v, dict) else v))
        for k, v in REVIEW_SETTING_DEFAULTS.items()
    }
    cfg = load_local_config()
    for top_key, setting_key in (
        ("default_pr_provider", "default_pr_provider"),
        ("default_tracker", "default_tracker"),
    ):
        top_val = str(cfg.get(top_key) or "").strip().lower()
        if top_val:
            out[setting_key] = top_val

    local_review = cfg.get("review") if isinstance(cfg.get("review"), dict) else {}
    repo_review = load_repo_review_policy(repo_dir)

    for source_cfg in (local_review, repo_review):
        if not isinstance(source_cfg, dict):
            continue
        if "tracker_max_lines" in source_cfg and "clickup_max_lines" not in source_cfg:
            val_tl = source_cfg.get("tracker_max_lines")
            if isinstance(val_tl, (int, float)) and not isinstance(val_tl, bool):
                out["clickup_max_lines"] = int(val_tl)
        elif "clickup_max_lines" in source_cfg and "tracker_max_lines" not in source_cfg:
            val_cl = source_cfg.get("clickup_max_lines")
            if isinstance(val_cl, (int, float)) and not isinstance(val_cl, bool):
                out["tracker_max_lines"] = int(val_cl)
        for key, default in REVIEW_SETTING_DEFAULTS.items():
            if key not in source_cfg:
                continue
            val = source_cfg[key]
            if key == "ui_path_patterns" and isinstance(val, list) and not val:
                continue
            if key == "builtin_rule_packs" and isinstance(val, (str, list)):
                out[key] = val.strip() if isinstance(val, str) else val
                continue
            if key == "critical_path_patterns" and isinstance(val, list):
                if val:
                    cur = list(out.get(key) or [])  # type: ignore[arg-type]
                    for item in val:
                        s = str(item).strip()
                        if s and s not in cur:
                            cur.append(s)
                    out[key] = cur
                continue
            if key == "risk_rule_packs" and isinstance(val, list):
                out[key] = _merge_rule_packs(out.get(key), val)
                continue
            if key in (
                "generated_artifact_patterns",
                "production_origins",
                "targeted_gates",
                "test_env_files",
                "extra_pre_dev_statuses",
                "mr_dedicate_markers",
            ) and isinstance(val, list):
                cur = list(out.get(key) or [])  # type: ignore[arg-type]
                for item in val:
                    if item not in cur:
                        cur.append(item)
                out[key] = cur
                continue
            if key == "gate_env_overrides" and isinstance(val, dict):
                merged_env = dict(out.get(key) or {})  # type: ignore[arg-type]
                for ek, ev in val.items():
                    if ek and ev is not None:
                        merged_env[str(ek)] = str(ev)
                out[key] = merged_env
                continue
            if key == "security_profile" and isinstance(val, str):
                prof = val.strip().lower()
                if prof in ("standard", "strict"):
                    out[key] = prof
                continue
            if key == "execution_trust_mode" and isinstance(val, str):
                mode = val.strip().lower()
                if mode in ("balanced", "strict"):
                    out[key] = mode
                continue
            if isinstance(default, bool) and isinstance(val, bool):
                out[key] = val
            elif isinstance(default, list) and isinstance(val, list):
                out[key] = val
            elif isinstance(default, int) and isinstance(val, (int, float)) and not isinstance(val, bool):
                out[key] = int(val)
            elif isinstance(default, str) and isinstance(val, str):
                out[key] = val.strip()

    for env_key, key in (
        ("CR_COMMENT_LANGUAGE", "comment_language"),
        ("CR_DEFAULT_PR_PROVIDER", "default_pr_provider"),
        ("CR_DEFAULT_TRACKER", "default_tracker"),
        ("CR_TRACKER_MAX_LINES", "tracker_max_lines"),
        ("CR_CLICKUP_MAX_LINES", "clickup_max_lines"),
        ("CR_MUST_FIX_SOFT_CAP", "must_fix_soft_cap"),
        ("CR_EXECUTION_TRUST_MODE", "execution_trust_mode"),
    ):
        raw = (os.environ.get(env_key) or "").strip()
        if not raw:
            continue
        if key == "execution_trust_mode":
            if raw.lower() in ("balanced", "strict"):
                out[key] = raw.lower()
        elif isinstance(REVIEW_SETTING_DEFAULTS[key], int):
            if raw.isdigit():
                out[key] = int(raw)
                if key == "tracker_max_lines":
                    out["clickup_max_lines"] = int(raw)
                elif key == "clickup_max_lines":
                    out["tracker_max_lines"] = int(raw)
        else:
            out[key] = raw.lower() if key in ("default_pr_provider", "default_tracker") else raw
    return out


def resolve_review_artifacts_dir(
    repo_dir: Optional[Path] = None,
    iid: Optional[int] = None,
    task_dir: Optional[Path] = None,
) -> Path:
    """
    Resolve local storage root for review artifacts (`changelog/`, `.probes/`).
    Uses `<task_dir>/evidence` when a tracker task folder exists; otherwise falls back to
    `CR_ARTIFACTS_DIR`, `config/local.json -> artifacts_dir`, or `<repo_dir>/.cr/<pr_IID|repo>`.
    """
    if task_dir and Path(task_dir).is_dir():
        return Path(task_dir) / "evidence"

    base: Optional[Path] = _expand(os.environ.get("CR_ARTIFACTS_DIR", ""))
    if not base:
        cfg = load_local_config()
        base = _expand(str(cfg.get("artifacts_dir") or ""))
    if not base:
        anchor = Path(repo_dir).resolve() if repo_dir else Path.cwd().resolve()
        base = anchor / ".cr"

    sub = f"pr_{iid}" if iid else "repo"
    return base / sub


def resolve_default_gitlab_origin(repo_dir: Optional[Path] = None) -> Optional[str]:
    """Infer default GitLab origin URL from env, local config, or current repo git remote."""
    env_url = (os.environ.get("CR_DEFAULT_GITLAB_URL") or os.environ.get("CR_GITLAB_URL") or "").strip()
    if env_url:
        return env_url.rstrip("/")

    cfg = load_local_config()
    cfg_url = str(cfg.get("default_gitlab_url") or "").strip()
    if cfg_url:
        return cfg_url.rstrip("/")

    target = repo_dir or Path.cwd()
    try:
        res = subprocess.run(
            ["git", "-C", str(target), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            rem = res.stdout.strip()
            if "://" in rem:
                u = urllib.parse.urlparse(rem)
                if u.hostname and "gitlab" in u.hostname.lower():
                    return f"{u.scheme or 'https'}://{u.hostname}"
            elif ":" in rem and not rem.startswith("/"):
                host = rem.split(":", 1)[0].split("@")[-1]
                if "gitlab" in host.lower():
                    return f"https://{host}"
    except Exception:
        pass
    return None


def resolve_chrome_bin() -> str:
    """Cross-platform Chrome / Chromium binary discovery (Linux, macOS, Windows)."""
    for env_key in ("BROWSER_CHROME", "CHROME_BIN"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            found = shutil.which(val) or (val if Path(val).is_file() else None)
            if found:
                return found

    if sys.platform == "darwin":
        mac_paths = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            str(Path.home() / "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        ]
        for mp in mac_paths:
            if Path(mp).is_file():
                return mp
    elif sys.platform.startswith("win"):
        win_paths = [
            os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
            os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
            os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
        ]
        for wp in win_paths:
            if Path(wp).is_file():
                return wp

    for cand in ("google-chrome-stable", "google-chrome", "chromium-browser", "chromium", "chrome"):
        found = shutil.which(cand)
        if found:
            return found

    raise FileNotFoundError("Chrome / Chromium binary not found. Set CHROME_BIN or install Google Chrome.")


def resolve_system_chrome_user_data_dir() -> Optional[Path]:
    """Cross-platform system Chrome User Data directory discovery."""
    if sys.platform == "darwin":
        p = Path.home() / "Library" / "Application Support" / "Google" / "Chrome"
    elif sys.platform.startswith("win"):
        local_app = os.environ.get("LOCALAPPDATA") or ""
        p = Path(local_app) / "Google" / "Chrome" / "User Data" if local_app else Path("__none__")
    else:
        p = Path.home() / ".config" / "google-chrome"
    return p if p.is_dir() else None


def resolve_review_chrome_profile_dir() -> Path:
    """
    Resolve dedicated headless-CDP Chrome profile directory.
    Priority: `CR_BROWSER_PROFILE_DIR` -> `config/local.json` (`browser_profile_dir`)
    -> existing or Gemini default (`~/.gemini/browser-profiles/pr-code-review`)
    -> agent-neutral `~/.config/pr-code-review/browser-profile` when running under Claude/Codex without `~/.gemini`.
    """
    env_dir = _expand(os.environ.get("CR_BROWSER_PROFILE_DIR", ""))
    if env_dir:
        return env_dir

    cfg = load_local_config()
    cfg_dir = _expand(str(cfg.get("browser_profile_dir") or ""))
    if cfg_dir:
        return cfg_dir

    home = Path.home()
    gemini_root = home / ".gemini"
    gemini_profile = gemini_root / "browser-profiles" / "pr-code-review"
    if gemini_profile.exists() or gemini_root.is_dir():
        return gemini_profile

    running_other_agent = any(
        os.environ.get(k)
        for k in (
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "CODEX_SANDBOX",
            "CODEX_THREAD_ID",
        )
    ) or (home / ".claude").is_dir() or (home / ".codex").is_dir()
    if running_other_agent:
        xdg_cfg = _expand(os.environ.get("XDG_CONFIG_HOME", ""))
        base_cfg = xdg_cfg if xdg_cfg else (home / ".config")
        return base_cfg / "pr-code-review" / "browser-profile"

    return gemini_profile
