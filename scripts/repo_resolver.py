#!/usr/bin/env python3
"""
Repository, MR/PR URL, and ClickUp Task ID Resolver (`scripts/repo_resolver.py`).
100% stack- and project-agnostic across GitLab (including nested subgroups), GitHub, and Bitbucket.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional, Tuple
import urllib.parse

from env_paths import find_repo_review_policy_file, resolve_workspaces_roots


@dataclass
class ParsedPRUrl:
    provider: str           # "gitlab" | "github" | "bitbucket"
    host: str               # e.g. "gitlab.example.com", "github.com", "bitbucket.org"
    origin: str             # e.g. "https://gitlab.example.com"
    project_path: str       # e.g. "group/subgroup/repo"
    iid: int                # MR IID or PR number
    web_url: str            # Canonical web URL

    def to_dict(self) -> dict:
        return asdict(self)


def parse_pr_url(url: str) -> Optional[ParsedPRUrl]:
    """Parse a GitLab MR, GitHub PR, or Bitbucket PR URL into normalized metadata."""
    raw = (url or "").strip()
    if not raw or "://" not in raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    scheme = parsed.scheme or "https"
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    origin = f"{scheme}://{host}{port_suffix}"
    path = parsed.path.strip("/")

    # 1. GitLab: /<group[/subgroup...]>/<repo>/-/merge_requests/<iid>[/...]
    m_gl = re.match(r"^(.+?)/-/merge_requests/(\d+)(?:/.*)?$", path)
    if not m_gl:
        m_gl = re.match(r"^(.+?)/merge_requests/(\d+)(?:/.*)?$", path)
    if m_gl:
        proj = m_gl.group(1).strip("/")
        iid = int(m_gl.group(2))
        return ParsedPRUrl(
            provider="gitlab",
            host=host,
            origin=origin,
            project_path=proj,
            iid=iid,
            web_url=f"{origin}/{proj}/-/merge_requests/{iid}",
        )

    # 2. GitHub: /<owner>/<repo>/pull/<num>[/...]
    m_gh = re.match(r"^([^/]+/[^/]+)/pull/(\d+)(?:/.*)?$", path)
    if m_gh and ("github" in host or host.endswith("ghe.com")):
        proj = m_gh.group(1).strip("/")
        iid = int(m_gh.group(2))
        return ParsedPRUrl(
            provider="github",
            host=host,
            origin=origin,
            project_path=proj,
            iid=iid,
            web_url=f"{origin}/{proj}/pull/{iid}",
        )

    # 3. Bitbucket: /<workspace>/<repo>/pull-requests/<id>[/...]
    m_bb = re.match(r"^([^/]+/[^/]+)/pull-requests/(\d+)(?:/.*)?$", path)
    if m_bb:
        proj = m_bb.group(1).strip("/")
        iid = int(m_bb.group(2))
        return ParsedPRUrl(
            provider="bitbucket",
            host=host,
            origin=origin,
            project_path=proj,
            iid=iid,
            web_url=f"{origin}/{proj}/pull-requests/{iid}",
        )

    return None


def normalize_git_remote(remote_url: str) -> Tuple[str, str]:
    """
    Normalize any git remote URL (SSH scp-like, ssh://, https://, custom SSH alias)
    into `(host_hint_lower, project_path_lower_without_dot_git)`.
    """
    r = (remote_url or "").strip()
    if not r:
        return ("", "")

    if "://" in r:
        p = urllib.parse.urlparse(r)
        host = (p.hostname or "").lower()
        proj = p.path.strip("/")
    elif ":" in r and not r.startswith("/"):
        left, proj = r.split(":", 1)
        host = left.split("@")[-1].lower()
        proj = proj.strip("/")
    else:
        return ("", "")

    if proj.endswith(".git"):
        proj = proj[:-4]
    return (host, proj.lower())


def find_local_repo(
    parsed_url: Optional[ParsedPRUrl],
    workspaces_root: Optional[str] = None,
    explicit_repo: Optional[str] = None,
) -> Optional[Path]:
    """Locate the local git repository matching a parsed MR/PR URL."""
    if explicit_repo:
        p = Path(explicit_repo).expanduser().resolve()
        if (p / ".git").exists():
            return p
        raise FileNotFoundError(f"Explicit --repo is not a git repository: {p}")

    # Check cwd first if inside a git repo
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if top.returncode == 0:
            cwd_repo = Path(top.stdout.strip()).resolve()
            if parsed_url is None or _repo_matches(cwd_repo, parsed_url):
                return cwd_repo
    except Exception:
        pass

    if parsed_url is None:
        return None

    exact_host_match: Optional[Path] = None
    path_only_match: Optional[Path] = None
    target_path = parsed_url.project_path.lower()
    target_host = parsed_url.host.lower()

    for root in resolve_workspaces_roots(explicit_root=workspaces_root):
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if not entry.is_dir() or not (entry / ".git").exists():
                continue
            for r_host, r_path in _list_repo_remotes(entry):
                if r_path == target_path:
                    if r_host == target_host or target_host.split(".")[0] in r_host:
                        exact_host_match = entry.resolve()
                        break
                    if path_only_match is None:
                        path_only_match = entry.resolve()
            if exact_host_match:
                break
        if exact_host_match:
            break

    return exact_host_match or path_only_match


def _list_repo_remotes(repo_dir: Path) -> List[Tuple[str, str]]:
    out = subprocess.run(
        ["git", "-C", str(repo_dir), "remote", "-v"],
        capture_output=True,
        text=True,
        timeout=3,
    )
    if out.returncode != 0:
        return []
    seen = set()
    results = []
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            norm = normalize_git_remote(parts[1])
            if norm[1] and norm not in seen:
                seen.add(norm)
                results.append(norm)
    return results


def _repo_matches(repo_dir: Path, parsed_url: ParsedPRUrl) -> bool:
    target_path = parsed_url.project_path.lower()
    for _, r_path in _list_repo_remotes(repo_dir):
        if r_path == target_path:
            return True
    return False


_NON_TASK_WORDS = {
    "feature", "bugfix", "hotfix", "release", "staging", "develop", "development",
    "master", "main", "phase1", "phase2", "phase3", "refactor", "chore", "fix",
    "update", "revert", "merge", "shopify", "magento", "default", "frontend", "backend",
}


def extract_clickup_task_id(
    texts: List[str],
    source_branch: str = "",
    commit_subjects: Optional[List[str]] = None,
    known_tasks_roots: Optional[List[Path]] = None,
) -> Optional[str]:
    """
    Deterministically extract ClickUp Task ID in strict confidence order:
    1. Explicit ClickUp URLs (`https://app.clickup.com/t/<id>` or `/t/<team>/<custom_id>`)
    2. Explicit `CU-<id>` or `#<7-12 alnum id>` markers in MR title/body or commit subjects
    3. Branch suffixes/tokens (`<PREFIX>-<clickup_id>` or `<clickup_id>-<slug>`)
    4. Existing folder match under known `tasks/` directories
    """
    all_blobs = [t for t in (texts or []) if t]
    commits = [c for c in (commit_subjects or []) if c]

    url_re = re.compile(
        r"https?://app\.clickup\.com/t/(?:\d+/)?([A-Za-z0-9_-]{6,24})",
        re.IGNORECASE,
    )
    for blob in all_blobs + commits:
        m = url_re.search(blob)
        if m:
            return m.group(1).strip()

    cu_tag_re = re.compile(r"\bCU-([a-z0-9]{7,12})\b", re.IGNORECASE)
    hash_id_re = re.compile(r"(?:^|[\s(\[])#([a-z0-9]{7,12})\b", re.IGNORECASE)
    for blob in all_blobs + commits:
        m = cu_tag_re.search(blob)
        if m and _looks_like_clickup_id(m.group(1)):
            return m.group(1).lower()
        for mh in hash_id_re.finditer(blob):
            cand = mh.group(1)
            if _looks_like_clickup_id(cand) and not _looks_like_git_sha_only(cand, commits):
                return cand.lower()

    if source_branch:
        tokens = [tok for tok in re.split(r"[/_\-]+", source_branch) if tok]
        if known_tasks_roots:
            for tok in tokens:
                if _exists_in_tasks_roots(tok, known_tasks_roots):
                    return tok.lower()
        for tok in tokens:
            if _looks_like_clickup_id(tok):
                return tok.lower()

    return None


_GENERIC_ISSUE_NOISE = {
    "UTF-8", "UTF-16", "SHA-1", "SHA-256", "SHA-512", "HTTP-1", "HTTP-2", "HTTP-3",
    "TLS-1", "ES-2020", "ES-2022", "ES-2024", "OS-2", "WCAG-2", "PR-1", "MR-1", "V-1",
}
_JIRA_LINEAR_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,9}-\d{1,6})\b")
_GH_ISSUE_REF_RE = re.compile(r"(?:fixes|closes|resolves|refs?|issue)\s+#(\d{1,6})\b", re.IGNORECASE)


def extract_issue_id(
    texts: List[str],
    source_branch: str = "",
    commit_subjects: Optional[List[str]] = None,
    known_tasks_roots: Optional[List[Path]] = None,
    tracker: str = "clickup",
) -> Tuple[Optional[str], Optional[str]]:
    """
    Resolve an issue/task identifier across trackers (`clickup` default, plus `jira`/`linear`/`github`/`none`).
    Returns `(issue_id, tracker_kind)`.
    """
    mode = (tracker or "clickup").strip().lower()
    if mode in ("none", "off", "disabled"):
        return (None, None)

    if mode in ("clickup", "auto"):
        cu_id = extract_clickup_task_id(
            texts=texts,
            source_branch=source_branch,
            commit_subjects=commit_subjects,
            known_tasks_roots=known_tasks_roots,
        )
        if cu_id:
            return (cu_id, "clickup")

    if mode == "clickup":
        # Still detect explicit Jira/Linear keys only as secondary hint if ClickUp is absent?
        # Keep strict clickup behavior unless mode allows generic trackers or key is explicit.
        pass

    all_blobs = [t for t in (texts or []) if t]
    commits = [c for c in (commit_subjects or []) if c]
    for blob in all_blobs + commits + ([source_branch] if source_branch else []):
        for m in _JIRA_LINEAR_RE.finditer(blob):
            key = m.group(1)
            if key.upper() not in _GENERIC_ISSUE_NOISE:
                return (key, "jira" if mode == "jira" else ("linear" if mode == "linear" else "issue"))

    for blob in all_blobs + commits:
        m_gh = _GH_ISSUE_REF_RE.search(blob)
        if m_gh:
            return (f"#{m_gh.group(1)}", "issue")

    return (None, None)


def _looks_like_clickup_id(token: str) -> bool:
    t = (token or "").strip().lower()
    if len(t) < 7 or len(t) > 12:
        return False
    if t in _NON_TASK_WORDS or not t.isalnum():
        return False
    has_digit = any(ch.isdigit() for ch in t)
    has_alpha = any(ch.isalpha() for ch in t)
    if not (has_digit and has_alpha):
        return False
    is_pure_hex = all(ch in "0123456789abcdef" for ch in t)
    if is_pure_hex and len(t) in (7, 8, 12):
        return False
    return True


def _looks_like_git_sha_only(token: str, commits: List[str]) -> bool:
    t = token.lower()
    if not all(ch in "0123456789abcdef" for ch in t):
        return False
    return any(c.lower().startswith(t) for c in commits)


def _exists_in_tasks_roots(token: str, roots: List[Path]) -> bool:
    t = token.strip().lower()
    if len(t) < 5:
        return False
    for root in roots:
        if not root or not root.is_dir():
            continue
        for child in root.iterdir():
            if child.is_dir() and child.name.lower().startswith(t):
                return True
    return False


_BACKEND_JS_DEPS = {"fastify", "express", "@nestjs/core", "hono", "drizzle-orm", "prisma", "@prisma/client"}
_CLICKUP_ONLY_CHANNEL_RE = re.compile(
    r"(?:clickup\s+only|do\s+not\s+post\s+review\s+comments\s+on\s+gitlab|chỉ\s+comment\s+(?:trên\s+)?clickup)",
    re.IGNORECASE,
)


def _collect_js_deps_and_configs(repo_dir: Path) -> Tuple[Dict[str, str], List[Path]]:
    """Collect root + workspace subpackage dependencies and package directories."""
    deps: Dict[str, str] = {}
    pkg_dirs: List[Path] = [repo_dir]
    has_workspaces = (repo_dir / "pnpm-workspace.yaml").is_file()

    root_pkg = repo_dir / "package.json"
    if root_pkg.is_file():
        try:
            pkg = json.loads(root_pkg.read_text(encoding="utf-8"))
        except Exception:
            pkg = {}
        deps.update(pkg.get("dependencies") or {})
        deps.update(pkg.get("devDependencies") or {})
        if pkg.get("workspaces"):
            has_workspaces = True

    if has_workspaces:
        sub_pkgs: List[Path] = []
        for pattern in ("apps/*/package.json", "packages/*/package.json"):
            sub_pkgs.extend(sorted(repo_dir.glob(pattern)))
        for sub_pkg in sub_pkgs[:15]:
            pkg_dirs.append(sub_pkg.parent)
            try:
                sp = json.loads(sub_pkg.read_text(encoding="utf-8"))
            except Exception:
                sp = {}
            deps.update(sp.get("dependencies") or {})
            deps.update(sp.get("devDependencies") or {})

    return deps, pkg_dirs


def detect_repo_stack(repo_dir: Path) -> List[str]:
    """Fast (<10ms) stack/platform detector matching `references/platform_lenses.md` sections."""
    stacks: List[str] = []

    if (repo_dir / "config" / "settings_schema.json").is_file() and (
        (repo_dir / "sections").is_dir() or (repo_dir / "layout" / "theme.liquid").is_file()
    ):
        stacks.append("Shopify OS 2.0")

    if (
        (repo_dir / "bin" / "magento").exists()
        or (repo_dir / "app" / "etc" / "di.xml").is_file()
        or (repo_dir / ".magento.app.yaml").is_file()
    ):
        stacks.append("Magento 2 / Adobe Commerce")

    if (repo_dir / "config.stencil.json").is_file() or (repo_dir / "stencil.conf.cjs").is_file() or (
        (repo_dir / "templates" / "layout" / "base.html").is_file() and (repo_dir / "config.json").is_file()
    ):
        stacks.append("BigCommerce Stencil")

    pkg_file = repo_dir / "package.json"
    if pkg_file.is_file() or (repo_dir / "pnpm-workspace.yaml").is_file():
        deps, pkg_dirs = _collect_js_deps_and_configs(repo_dir)
        has_next_cfg = any(
            (d / cfg).is_file()
            for d in pkg_dirs
            for cfg in ("next.config.js", "next.config.mjs", "next.config.ts")
        )
        has_nuxt_cfg = any((d / cfg).is_file() for d in pkg_dirs for cfg in ("nuxt.config.ts", "nuxt.config.js", "nuxt.config.mjs"))
        has_svelte_cfg = any((d / cfg).is_file() for d in pkg_dirs for cfg in ("svelte.config.js", "svelte.config.ts", "svelte.config.mjs"))
        has_astro_cfg = any((d / cfg).is_file() for d in pkg_dirs for cfg in ("astro.config.mjs", "astro.config.ts", "astro.config.js"))
        has_angular_cfg = any((d / "angular.json").is_file() for d in pkg_dirs)

        if "react-native" in deps or "expo" in deps:
            stacks.append("Mobile (React Native / Expo)")
        if "next" in deps or has_next_cfg:
            stacks.append("Next.js / React")
        elif "nuxt" in deps or "vue" in deps or has_nuxt_cfg:
            stacks.append("Vue / Nuxt")
        elif "@sveltejs/kit" in deps or "svelte" in deps or has_svelte_cfg:
            stacks.append("Svelte / SvelteKit")
        elif "astro" in deps or has_astro_cfg:
            stacks.append("Astro")
        elif "@angular/core" in deps or has_angular_cfg:
            stacks.append("Angular")
        elif "react" in deps and "Mobile (React Native / Expo)" not in stacks:
            stacks.append("React")

        if any(dep in deps for dep in _BACKEND_JS_DEPS):
            stacks.append("Backend API (Node/TypeScript)")
        elif not stacks and pkg_file.is_file():
            stacks.append("Node / TypeScript")

    if (repo_dir / "artisan").is_file() or (
        (repo_dir / "composer.json").is_file() and "Magento 2 / Adobe Commerce" not in stacks
    ):
        comp_txt = ""
        if (repo_dir / "composer.json").is_file():
            comp_txt = (repo_dir / "composer.json").read_text(encoding="utf-8", errors="ignore").lower()
        if "magento" in comp_txt and "Magento 2 / Adobe Commerce" not in stacks:
            stacks.append("Magento 2 / Adobe Commerce")
        elif "laravel" in comp_txt or (repo_dir / "artisan").is_file():
            stacks.append("Laravel / PHP")
        elif "Magento 2 / Adobe Commerce" not in stacks:
            stacks.append("PHP")

    if (repo_dir / "pyproject.toml").is_file() or (repo_dir / "requirements.txt").is_file() or (repo_dir / "manage.py").is_file():
        stacks.append("Python")

    if (repo_dir / "go.mod").is_file():
        stacks.append("Go")

    if (repo_dir / "Cargo.toml").is_file():
        stacks.append("Rust")

    if any(
        (repo_dir / f).is_file()
        for f in ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    ):
        stacks.append("Java / Kotlin")

    if (
        (repo_dir / "Directory.Build.props").is_file()
        or any(repo_dir.glob("*.sln"))
        or any(repo_dir.glob("*.csproj"))
        or any(repo_dir.glob("*/*.csproj"))
    ):
        stacks.append(".NET / C#")

    if (repo_dir / "Gemfile").is_file() or (repo_dir / "config" / "routes.rb").is_file():
        stacks.append("Ruby / Rails")

    if (repo_dir / "pubspec.yaml").is_file():
        stacks.append("Mobile (Flutter / Dart)")

    if (
        (repo_dir / "Package.swift").is_file()
        or any(repo_dir.glob("*.xcodeproj"))
        or any(repo_dir.glob("*.xcworkspace"))
    ):
        stacks.append("Mobile (iOS / Swift)")

    has_iac_or_edge = (
        (repo_dir / "sst.config.ts").is_file()
        or (repo_dir / "sst.config.mjs").is_file()
        or any(repo_dir.glob("apps/*/sst.config.*"))
        or (repo_dir / "wrangler.jsonc").is_file()
        or (repo_dir / "wrangler.toml").is_file()
        or (repo_dir / "serverless.yml").is_file()
        or (repo_dir / "infra" / "cloudflare").is_dir()
        or (repo_dir / "ops" / "iam").is_dir()
        or any(repo_dir.glob("*.tf"))
    )
    if has_iac_or_edge:
        stacks.append("IaC / Edge")

    has_containers_or_ci = (
        (repo_dir / "Dockerfile").is_file()
        or any(repo_dir.glob("Dockerfile.*"))
        or (repo_dir / "docker-compose.yml").is_file()
        or (repo_dir / "docker-compose.yaml").is_file()
        or (repo_dir / "compose.yml").is_file()
        or (repo_dir / "compose.yaml").is_file()
        or (repo_dir / "Chart.yaml").is_file()
        or (repo_dir / ".github" / "workflows").is_dir()
        or (repo_dir / ".gitlab-ci.yml").is_file()
    )
    if has_containers_or_ci:
        stacks.append("Containers / CI")

    return stacks or ["Generic"]


def discover_project_context_files(repo_dir: Path, hints: Optional[List[str]] = None) -> Dict[str, object]:
    """Discover project instruction files, constraints (repo or workspace parent), detected stack, and matching specs."""
    instruction_files: List[str] = []
    search_bases = [repo_dir]
    if repo_dir.parent != repo_dir:
        search_bases.append(repo_dir.parent)

    for base in search_bases:
        for candidate in (
            "AGENTS.md",
            "AGENTS.override.md",
            "CLAUDE.md",
            ".claude/CLAUDE.md",
            "GEMINI.md",
            ".gemini.md",
            ".gemini/GEMINI.md",
            "docs/AGENTS.md",
        ):
            p = base / candidate
            if p.is_file():
                resolved = str(p.resolve())
                if resolved not in instruction_files:
                    instruction_files.append(resolved)

    constraints_path: Optional[Path] = None
    for base in search_bases:
        cand = base / "tasks" / "CONSTRAINTS.md"
        if cand.is_file():
            constraints_path = cand.resolve()
            break

    constraints_rules: List[str] = []
    preferred_review_channel: Optional[str] = None
    if constraints_path:
        c_text = constraints_path.read_text(encoding="utf-8", errors="ignore")
        for raw_line in c_text.splitlines():
            line = raw_line.strip()
            if line.startswith(("-", "*")) and len(line) > 2:
                constraints_rules.append(line.lstrip("-* ").strip())
                if len(constraints_rules) >= 30:
                    break
        if _CLICKUP_ONLY_CHANNEL_RE.search(c_text):
            preferred_review_channel = "clickup-only"

    spec_dirs = []
    for d in ("docs/tasks", "docs/blueprint", "docs/architecture", "docs/specs", "docs"):
        dp = repo_dir / d
        if dp.is_dir():
            spec_dirs.append(str(dp))

    matched_specs: List[str] = []
    clean_hints = [h.lower() for h in (hints or []) if h and len(h) >= 3]
    if clean_hints:
        docs_root = repo_dir / "docs"
        if docs_root.is_dir():
            for md in sorted(docs_root.rglob("*.md")):
                name_low = md.name.lower()
                if any(h in name_low for h in clean_hints):
                    matched_specs.append(str(md))

    policy_path = find_repo_review_policy_file(repo_dir)

    return {
        "detected_stack": detect_repo_stack(repo_dir),
        "instruction_files": instruction_files,
        "constraints_file": str(constraints_path) if constraints_path else None,
        "constraints_rules": constraints_rules,
        "preferred_review_channel": preferred_review_channel,
        "review_policy_file": str(policy_path) if policy_path else None,
        "spec_dirs": spec_dirs,
        "matched_specs": matched_specs[:15],
    }
