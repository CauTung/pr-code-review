#!/usr/bin/env python3
"""
Tracker Governance Bridge (`scripts/tracker_bridge.py`) — ClickUp/task-sync default with standalone .cr/ fallback.

Portable bridge to `task_sync.py` (resolved dynamically via `env_paths.py`):
- Syncs & locates exact `tasks/<TASK_ID>/` folder across any configured workspace root
- Extracts ClickUp status, budget (`estimated_h` vs `spent_h`), assignee `@mention`,
  and Vietnamese pronouns (`call` / `self`) from `task-sync-tool/config.json`
- Enforces policy-exempt marker (`mr_dedicate_markers`) guard and Sequential Status Flow Guard (`in progress` first)
- Scaffolds optional drafts inside `tasks/<TASK_ID>/evidence/changelog/` and validates zero local paths
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

from env_paths import (
    load_task_sync_config,
    resolve_review_artifacts_dir,
    resolve_review_settings,
    resolve_task_sync_root,
    resolve_workspaces_roots,
)
from findings import (
    check_channel_draft,
    clickup_length_warning,
    latest_prior_findings,
    load_findings,
    mask_secrets,
    render_clickup_focus_lines,
    render_gitlab_markdown,
    render_resource_template,
    scaffold_findings_file,
    validate_findings,
)

PRE_DEV_STATUSES = {
    "to do",
    "todo",
    "open",
    "backlog",
    "request for estimate",
    "waiting for estimate",
    "estimating",
    "estimate",
    "waiting client confirm et",
    "estimate confirmed",
    "on hold",
}


def _resolve_pre_dev_statuses(review_cfg: Dict[str, Any], task_sync_cfg: Dict[str, Any]) -> set[str]:
    statuses = set(PRE_DEV_STATUSES)
    raw_lists = [
        review_cfg.get("extra_pre_dev_statuses") or [],
        ((task_sync_cfg.get("clickup") or {}).get("pre_dev_statuses") or []),
    ]
    env_extra = (os.environ.get("CR_PRE_DEV_STATUSES") or "").strip()
    if env_extra:
        raw_lists.append([s.strip() for s in env_extra.split(",") if s.strip()])
    for items in raw_lists:
        if isinstance(items, list):
            for st in items:
                norm = re.sub(r"\s+", " ", str(st or "").strip().lower())
                if norm:
                    statuses.add(norm)
    return statuses


def _resolve_mr_dedicate_markers(review_cfg: Dict[str, Any], task_sync_cfg: Dict[str, Any]) -> List[str]:
    markers: List[str] = []
    raw_lists = [
        review_cfg.get("mr_dedicate_markers") or [],
        ((task_sync_cfg.get("clickup") or {}).get("mr_dedicate_markers") or []),
    ]
    env_extra = (os.environ.get("CR_MR_DEDICATE_MARKERS") or "").strip()
    if env_extra:
        raw_lists.append([s.strip() for s in env_extra.split(",") if s.strip()])
    for items in raw_lists:
        if isinstance(items, list):
            for tok in items:
                low = str(tok or "").strip().lower()
                if low and low not in markers:
                    markers.append(low)
    return markers

LOCAL_PATH_LEAK_RE = re.compile(
    r"(?:file:///\S+|/(?:var|home|Users|opt|srv|mnt)/[^\s)\"']+|[A-Za-z]:\\[^\s)\"']+|\btasks/[A-Za-z0-9_-]+/\S+|\bevidence/(?:changelog|screenshots|probes|\.probes)/\S+)",
    re.IGNORECASE,
)

PLACEHOLDER_LEAK_RE = re.compile(
    r"(?:<(?:short_sha|merge_short_sha|file_path|line_range|target_branch|source_branch|MR_URL|dev_mention|pm_mention|TODO)[^>]*>"
    r"|\{(?:link_pr|scope|main_changes|review_focus)\})"
)


def _get_task_sync_script() -> Optional[Path]:
    root = resolve_task_sync_root()
    if root and (root / "task_sync.py").is_file():
        return root / "task_sync.py"
    return None


def find_task_dir(
    task_id: str,
    repo_dir: Optional[Path] = None,
    config: Optional[dict] = None,
) -> Optional[Path]:
    """Locate `tasks/<TASK_ID>` across the target repo and configured workspace roots."""
    cfg = config if config is not None else load_task_sync_config()
    clean_id = (task_id or "").strip()
    if not clean_id:
        return None
    pat = re.compile(rf"^{re.escape(clean_id)}(?:[-_].*)?$", re.IGNORECASE)

    search_roots: List[Path] = []
    if repo_dir:
        search_roots.append(repo_dir / "tasks")
    cwd_tasks = Path.cwd() / "tasks"
    if cwd_tasks not in search_roots:
        search_roots.append(cwd_tasks)

    base_candidates: List[Path] = []
    cfg_base = (cfg.get("output_base_dir") or "").strip()
    if cfg_base:
        p = Path(cfg_base).expanduser()
        if p.is_dir():
            base_candidates.append(p)
    for ws in resolve_workspaces_roots():
        if ws not in base_candidates:
            base_candidates.append(ws)

    cu_default = ((cfg.get("clickup") or {}).get("default_project") or "").strip()
    for base_dir in base_candidates:
        if cu_default and (base_dir / cu_default / "tasks").is_dir():
            t_def = base_dir / cu_default / "tasks"
            if t_def not in search_roots:
                search_roots.append(t_def)
        for child in sorted(base_dir.iterdir()):
            t_dir = child / "tasks"
            if child.is_dir() and t_dir.is_dir() and t_dir not in search_roots:
                search_roots.append(t_dir)

    for t_root in search_roots:
        if not t_root.is_dir():
            continue
        for entry in sorted(t_root.iterdir()):
            if entry.is_dir() and pat.match(entry.name):
                return entry.resolve()
    return None


def sync_clickup_task(task_id: str, update_only: bool = True) -> Dict[str, Any]:
    """Invoke `task_sync.py --task <ID> [--update]` to refresh local ticket metadata."""
    ts_script = _get_task_sync_script()
    if not ts_script:
        return {"ran": False, "returncode": -1, "output": "task_sync.py not found in PATH or configured workspace roots."}

    cmd = [sys.executable, str(ts_script), "--task", task_id]
    if update_only:
        cmd.append("--update")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return {
        "ran": True,
        "returncode": proc.returncode,
        "output": mask_secrets((proc.stdout + "\n" + proc.stderr).strip()[-1200:]),
    }


def _match_member_in_config(
    query: str,
    members: Dict[str, dict],
    default_call: str,
    default_self: str,
) -> Optional[Dict[str, str]]:
    q = (query or "").strip().lstrip("@")
    if not q:
        return None
    q_low = q.lower()
    paren_m = re.search(r"\(([^)]+)\)", q)
    paren_token = paren_m.group(1).strip().lstrip("@").lower() if paren_m else ""
    base_name = re.sub(r"\s*\([^)]*\)", "", q).strip().lower()

    for _, m in members.items():
        name = (m.get("name") or "").strip()
        email = (m.get("email") or "").strip()
        email_prefix = email.split("@")[0].lower() if "@" in email else ""
        name_low = name.lower()
        if (
            (name_low and (q_low == name_low or (base_name and base_name == name_low) or q_low in name_low or (base_name and base_name in name_low)))
            or (email_prefix and (q_low == email_prefix or paren_token == email_prefix or base_name == email_prefix))
        ):
            handle = f"@{email_prefix}" if email_prefix else f"@{name}"
            return {
                "name": name,
                "handle": handle,
                "name_tag": f"@{name}" if name else handle,
                "call": m.get("call") or default_call,
                "self": m.get("self") or default_self,
            }
    return None


def resolve_member_salutation(
    person_query: str,
    config: Optional[dict] = None,
    preferred_author: str = "",
) -> Dict[str, str]:
    """
    Resolve ClickUp `@mention` handle and Vietnamese pronouns (`call` / `self`)
    from `task-sync-tool/config.json -> clickup.member_salutations`.
    Prioritizes `preferred_author` (e.g. MR author) and handles comma-separated multi-assignees cleanly.
    """
    cfg = config if config is not None else load_task_sync_config()
    sal_cfg = ((cfg.get("clickup") or {}).get("member_salutations") or {})
    default_call = sal_cfg.get("default_call") or "em"
    default_self = sal_cfg.get("default_self") or "anh"
    members: Dict[str, dict] = sal_cfg.get("members") or {}

    pref = (preferred_author or "").strip().lstrip("@")
    candidates = [part.strip() for part in re.split(r"[,;]+", person_query or "") if part.strip()]
    if pref:
        matched_pref = _match_member_in_config(pref, members, default_call, default_self)
        if matched_pref:
            return matched_pref
        pref_low = pref.lower()
        for cand in candidates:
            if pref_low in cand.lower():
                matched_cand = _match_member_in_config(cand, members, default_call, default_self)
                if matched_cand:
                    return matched_cand
    else:
        for cand in candidates:
            matched = _match_member_in_config(cand, members, default_call, default_self)
            if matched:
                return matched

    fallback_token = pref or (candidates[0].lstrip("@") if candidates else "")
    paren_fb = re.search(r"\(([^)]+)\)", fallback_token)
    if paren_fb:
        fallback_handle = f"@{paren_fb.group(1).strip().lstrip('@')}"
    elif fallback_token:
        fallback_handle = f"@{fallback_token}"
    else:
        fallback_handle = "@dev"

    return {
        "name": fallback_token,
        "handle": fallback_handle,
        "name_tag": f"@{fallback_token}" if fallback_token else fallback_handle,
        "call": default_call,
        "self": default_self,
    }


FIGMA_URL_RE = re.compile(
    r"https?://(?:www\.)?figma\.com/(?:design|file|proto|board)/[^\s)\"'>\]]+",
    re.IGNORECASE,
)
PREVIEW_URL_RE = re.compile(
    r"https?://[^\s)\"'>\]]*(?:preview_theme_id=\d+|\.myshopify\.com|\.vercel\.app|\.netlify\.app|staging\.|preview\.|uat\.|dev\.)[^\s)\"'>\]]*",
    re.IGNORECASE,
)


def extract_design_and_preview_links(*texts: str) -> Dict[str, List[str]]:
    """Extract unique Figma design URLs and staging/preview URLs from ticket/MR markdown."""
    figma: List[str] = []
    preview: List[str] = []
    for blob in texts:
        if not blob:
            continue
        for m in FIGMA_URL_RE.finditer(blob):
            u = m.group(0).rstrip(".,;:")
            if u not in figma:
                figma.append(u)
        for m in PREVIEW_URL_RE.finditer(blob):
            u = m.group(0).rstrip(".,;:")
            if u not in preview and "figma.com" not in u.lower():
                preview.append(u)
    return {"figma_urls": figma[:10], "preview_urls": preview[:10]}


def inspect_clickup_task(
    task_id: str,
    repo_dir: Optional[Path] = None,
    do_sync: bool = True,
    preferred_author: str = "",
) -> Dict[str, Any]:
    """Return complete ClickUp governance snapshot for a task."""
    cfg = load_task_sync_config()
    sync_res = sync_clickup_task(task_id, update_only=True) if do_sync else {"ran": False}
    task_dir = find_task_dir(task_id, repo_dir=repo_dir, config=cfg)

    raw_data: dict = {}
    ticket_md = ""
    if task_dir:
        for jf in ("raw_data_clickup.json", "raw_data.json"):
            jp = task_dir / jf
            if jp.is_file():
                try:
                    raw_data = json.loads(jp.read_text(encoding="utf-8"))
                    break
                except Exception:
                    pass
        md_file = task_dir / "00_clickup_ticket.md"
        if md_file.is_file():
            ticket_md = md_file.read_text(encoding="utf-8", errors="ignore")

    status_raw = (raw_data.get("status") or "").strip()
    status_norm = re.sub(r"\s+", " ", status_raw.lower())
    summary = (raw_data.get("summary") or "").strip()
    assignee = (raw_data.get("assignee") or "").strip()
    if assignee.lower() == "unassigned":
        assignee = ""

    est_ms = raw_data.get("time_estimate") or 0
    spent_ms = raw_data.get("time_spent") or 0
    est_h = round(est_ms / 3_600_000, 2) if isinstance(est_ms, (int, float)) and est_ms else 0.0
    spent_h = round(spent_ms / 3_600_000, 2) if isinstance(spent_ms, (int, float)) and spent_ms else 0.0

    agents_text_parts: List[str] = []
    if repo_dir:
        for doc_name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".gemini.md"):
            doc_path = repo_dir / doc_name
            if doc_path.is_file():
                agents_text_parts.append(doc_path.read_text(encoding="utf-8", errors="ignore"))
    agents_text = "\n".join(agents_text_parts)
    review_cfg = resolve_review_settings(repo_dir)
    dedicate_markers = _resolve_mr_dedicate_markers(review_cfg, cfg)
    dedicate_blob = f"{summary}\n{ticket_md}\n{agents_text}".lower()
    is_mr_dedicate = any(marker in dedicate_blob for marker in dedicate_markers)

    pre_dev_statuses = _resolve_pre_dev_statuses(review_cfg, cfg)
    needs_in_progress_first = bool(status_norm and status_norm in pre_dev_statuses)
    already_reviewed_or_later = status_norm in {
        "internal reviewed/merged",
        "ready for test",
        "testing",
        "uat",
        "resolve",
        "resolved",
        "closed",
    }

    dev_sal = resolve_member_salutation(assignee, config=cfg, preferred_author=preferred_author)
    changelog_dir = (task_dir / "evidence" / "changelog") if task_dir else None
    if changelog_dir:
        changelog_dir.mkdir(parents=True, exist_ok=True)

    links = extract_design_and_preview_links(
        str(raw_data.get("description_md") or ""),
        ticket_md,
    )

    recent_comments: List[Dict[str, str]] = []
    for c in (raw_data.get("comments") or []):
        if not isinstance(c, dict):
            continue
        author = str(c.get("author") or (c.get("user") or {}).get("username") or "").strip()
        if author.lower().endswith("bot") or author.lower() in ("clickup bot", "automation bot"):
            continue
        body = str(c.get("text") or c.get("comment_text") or c.get("body") or "").strip()
        if body:
            recent_comments.append({"author": author or "member", "preview": re.sub(r"\s+", " ", body)[:220]})
    recent_comments = recent_comments[-3:]

    return {
        "task_id": task_id,
        "synced": bool(task_dir),
        "sync_command_result": sync_res,
        "task_dir": str(task_dir) if task_dir else None,
        "changelog_dir": str(changelog_dir) if changelog_dir else None,
        "summary": summary,
        "url": raw_data.get("url") or f"https://app.clickup.com/t/{task_id}",
        "status": status_raw,
        "status_normalized": status_norm,
        "needs_in_progress_first": needs_in_progress_first,
        "already_reviewed_or_later": already_reviewed_or_later,
        "is_mr_dedicate": is_mr_dedicate,
        "assignee": assignee,
        "dev_salutation": dev_sal,
        "budget": {
            "estimated_hours": est_h,
            "spent_hours": spent_h,
            "remaining_hours": round(est_h - spent_h, 2),
        },
        "figma_urls": links["figma_urls"],
        "preview_urls": links["preview_urls"],
        "recent_comments": recent_comments,
    }


def scaffold_changelog_draft(
    task_id: str,
    kind: str,
    repo_dir: Optional[Path] = None,
    iid: Optional[int] = None,
    round_num: int = 1,
    mr_url: str = "",
    source_branch: str = "",
    target_branch: str = "",
    short_sha: str = "",
    checks_summary: str = "",
    scope_lines: Optional[List[str]] = None,
    focus_lines: Optional[List[str]] = None,
    notes_lines: Optional[List[str]] = None,
    pm_query: str = "",
    extra_hours: str = "",
    overwrite: bool = False,
    findings_file: Optional[Path] = None,
    note_url: str = "",
    runtime_note: str = "",
    language: str = "",
    verdict: str = "",
) -> Path:
    """
    Create an optional standardized Markdown draft inside `<task_dir>/evidence/changelog/`.
    Kinds: `findings` | `review` | `review-status` | `re-review` | `approved` | `merged` | `pm-et`
    """
    snapshot = inspect_clickup_task(task_id, repo_dir=repo_dir, do_sync=not bool(find_task_dir(task_id, repo_dir)))
    if not snapshot["changelog_dir"]:
        raise RuntimeError(
            f"Could not locate or sync ClickUp task directory for '{task_id}'. Run `task_sync.py --task {task_id}` first."
        )
    c_dir = Path(snapshot["changelog_dir"])
    c_dir.mkdir(parents=True, exist_ok=True)
    mr_tag = f"mr{iid}" if iid else "pr"

    review_cfg = resolve_review_settings()
    resolved_lang = (language or str(review_cfg.get("comment_language") or "")).strip() or "vi"

    if kind == "findings":
        r_num = max(1, round_num)
        prev_doc = None
        if iid and r_num > 1:
            prev_p = latest_prior_findings(c_dir, iid, before_round=r_num)
            if prev_p:
                prev_doc = load_findings(prev_p)
        receipt = None
        if snapshot.get("task_dir"):
            probes_dir = Path(snapshot["task_dir"]) / "evidence" / ".probes"
            if probes_dir.is_dir():
                pat = f"mr_{iid}_verify_*.json" if iid else "*verify_*.json"
                pfs = sorted(probes_dir.glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
                if pfs:
                    try:
                        receipt = json.loads(pfs[0].read_text(encoding="utf-8"))
                    except Exception:
                        receipt = None
        return scaffold_findings_file(
            c_dir,
            iid=iid or 0,
            round_num=r_num,
            short_sha=short_sha or "HEAD",
            receipt=receipt,
            prev_doc=prev_doc,
            language=resolved_lang,
            overwrite=overwrite,
        )

    doc: Optional[Dict[str, Any]] = load_findings(findings_file) if findings_file else None

    dev_sal = snapshot["dev_salutation"]
    dev_call = dev_sal["call"]

    if kind == "review":
        out_path = c_dir / f"{mr_tag}_review.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=1)
        else:
            content = render_resource_template(
                "pr_review.md",
                {"checks_summary": checks_summary or "quality gate, merge check"},
            )
    elif kind == "review-status":
        if snapshot["is_mr_dedicate"]:
            raise RuntimeError(
                f"Task {task_id} matches a status-exempt policy marker — ClickUp internal status draft is forbidden by policy."
            )
        out_path = c_dir / f"{mr_tag}_review_status.md"
        v_str = (doc.get("verdict") if doc else "") or verdict or "REQUEST CHANGES"
        br_note = (
            f" (branch `{source_branch}` -> `{target_branch}`, commit `{short_sha or 'HEAD'}`, đã review — Request Changes, chưa merge)"
            if source_branch and target_branch
            else f" (commit `{short_sha or 'HEAD'}`, đã review — Request Changes, chưa merge)"
        )
        s_bullets = "\n".join(f"- {s}" for s in (scope_lines or ["Review PR theo Acceptance Criteria và quality gates."]))
        if doc is not None and not focus_lines:
            f_list = render_clickup_focus_lines(doc, note_url=note_url)
            f_list.append(f"{dev_call.capitalize()} cập nhật xong đẩy commit mới rồi báo lại để re-review nhé.")
        else:
            f_list = focus_lines or [
                f"Automated checks ({checks_summary or 'lint/typecheck/tests'}) PASS; cần xử lý các điểm dưới đây trước khi merge:",
                "**Must Fix**: mô tả lỗi và hướng sửa.",
                "**Should Fix**: mô tả điểm cần bổ sung.",
                f"{dev_call.capitalize()} cập nhật xong đẩy commit mới rồi báo lại để re-review và merge nhé.",
            ]
        f_bullets = "\n".join(f"- {f}" for f in f_list)
        extra_block = ""
        if notes_lines:
            extra_block = "\n\nLưu ý cần theo dõi:\n" + "\n".join(f"- {n}" for n in notes_lines)
        content = render_resource_template(
            "tracker_review_status.md",
            {
                "dev_handle": dev_sal["handle"],
                "verdict": v_str,
                "mr_url": mr_url,
                "branch_note": br_note,
                "scope_bullets": s_bullets,
                "focus_bullets": f_bullets,
                "extra_block": extra_block,
            },
        )
    elif kind == "re-review":
        r_num = max(2, round_num)
        out_path = c_dir / f"{mr_tag}_review_r{r_num}.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=r_num)
        else:
            content = render_resource_template(
                "pr_re_review.md",
                {
                    "round_num": str(r_num),
                    "short_sha": short_sha or "HEAD",
                    "checks_summary": checks_summary or "quality gate, merge check",
                },
            )
    elif kind == "approved":
        out_path = c_dir / f"{mr_tag}_approved.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=round_num)
        else:
            v_str = verdict or "APPROVED"
            rt_str = runtime_note or "N/A"
            resolved_bullets = "\n".join(f"- {s}" for s in (scope_lines or ["All review items verified and resolved."]))
            notes_block = ""
            if notes_lines:
                notes_block = "\n\n**Pre-release / Deployment Notes:**\n" + "\n".join(f"- {n}" for n in notes_lines)
            content = render_resource_template(
                "pr_approved.md",
                {
                    "verdict": v_str,
                    "runtime_note": rt_str,
                    "checks_summary": checks_summary or "quality gate, merge check",
                    "short_sha": short_sha or "HEAD",
                    "resolved_bullets": resolved_bullets,
                    "target_branch": target_branch or "target",
                    "notes_block": notes_block,
                },
            )
    elif kind == "merged":
        if snapshot["is_mr_dedicate"]:
            raise RuntimeError(
                f"Task {task_id} matches a status-exempt policy marker — ClickUp `internal_reviewed_merged.md` is forbidden by policy."
            )
        out_path = c_dir / "internal_reviewed_merged.md"
        v_str = (doc.get("verdict") if doc else "") or verdict or "APPROVED"
        rt_str = (doc.get("runtime") if doc else "") or runtime_note or "N/A"
        br_note = (
            f" (branch `{source_branch}` -> `{target_branch}`, commit `{short_sha}`, merged without deleting source branch)"
            if source_branch and target_branch
            else " (merged without deleting source branch)"
        )
        s_bullets = "\n".join(f"- {s}" for s in (scope_lines or ["Delivered feature scope and addressed all code review items."]))
        if doc is not None and not focus_lines:
            f_list = [l for l in render_clickup_focus_lines(doc, note_url=note_url) if not l.startswith("Runtime:")]
            f_list.append(
                f"Automated quality checks ({checks_summary or 'lint/build/tests'}) PASS; merged into `{target_branch or 'target'}`."
            )
        else:
            f_list = focus_lines or [
                f"Automated quality checks ({checks_summary or 'lint/build/tests'}) PASS (0 errors); approved and merged into `{target_branch or 'target'}`.",
                f"{dev_call.capitalize()} kiểm tra lại trên môi trường preview/staging rồi chuyển `ready for test` bàn giao QA kèm evidence nhé.",
            ]
        f_bullets = "\n".join(f"- {f}" for f in f_list)
        extra_notes = list(notes_lines or [])
        if doc is not None:
            for f in doc.get("findings") or []:
                if f["status"] == "deferred":
                    line = f"[{f['id']}] {f['title']} — {f['status_raw']}"
                    if line not in extra_notes:
                        extra_notes.append(line)
        extra_block = ""
        if extra_notes:
            extra_block = "\n\nLưu ý cần theo dõi:\n" + "\n".join(f"- {n}" for n in extra_notes)
        content = render_resource_template(
            "tracker_merged.md",
            {
                "dev_handle": dev_sal["handle"],
                "verdict": v_str,
                "runtime_note": rt_str,
                "mr_url": mr_url,
                "branch_note": br_note,
                "scope_bullets": s_bullets,
                "focus_bullets": f_bullets,
                "extra_block": extra_block,
            },
        )
    elif kind == "pm-et":
        out_path = c_dir / "comment_pm_et.md"
        pm_sal = resolve_member_salutation(pm_query) if pm_query else {"name_tag": "@PM", "call": "em", "self": "anh"}
        p_self = pm_sal["self"].capitalize()
        hrs = extra_hours or "1.5h"
        reasons = "\n".join(f"  - {s}" for s in (scope_lines or ["Bổ sung hạng mục theo spec/SOW chưa có trong bản thiết kế ban đầu (không bao gồm thời gian fix bug của dev)."]))
        content = render_resource_template(
            "tracker_pm_et.md",
            {
                "pm_tag": pm_sal["name_tag"],
                "pm_self": p_self,
                "mr_tag": f" #{iid}" if iid else "",
                "hours": hrs,
                "reasons": reasons,
            },
        )
    else:
        raise ValueError(f"Unsupported draft kind: {kind!r}")

    if out_path.exists() and not overwrite:
        return out_path
    out_path.write_text(content, encoding="utf-8")
    return out_path


def validate_clickup_draft(
    file_path: Path,
    target_status: Optional[str] = None,
    is_mr_dedicate: bool = False,
    needs_in_progress_first: bool = False,
    findings_file: Optional[Path] = None,
    prev_findings_file: Optional[Path] = None,
    warnings_out: Optional[List[str]] = None,
    require_critical_security: bool = False,
) -> Tuple[bool, List[str]]:
    """Pre-flight validator enforcing ClickUp comment hygiene, tracker policy, and canonical findings SSOT."""
    errors: List[str] = []
    p = Path(file_path).expanduser().resolve()

    if not p.is_file():
        return False, [f"Draft file does not exist: {p}"]

    parts = p.parts
    if len(parts) < 4 or parts[-3] != "evidence" or parts[-2] != "changelog":
        errors.append(
            f"Draft file MUST reside inside `tasks/<TASK_ID>/evidence/changelog/` (got: {p})."
        )

    text = p.read_text(encoding="utf-8").strip()
    if not text:
        errors.append("Draft file is empty.")
        return False, errors

    m_path = LOCAL_PATH_LEAK_RE.search(text)
    if m_path:
        errors.append(
            f"Forbidden local filesystem path '{m_path.group(0)}' detected in ClickUp comment. Use `--attach` instead."
        )

    m_ph = PLACEHOLDER_LEAK_RE.search(text)
    if m_ph:
        errors.append(f"Unreplaced template placeholder '{m_ph.group(0)}' detected.")

    if is_mr_dedicate and target_status:
        errors.append(
            "Status-exempt policy marker detected: ClickUp internal status transitions are strictly forbidden."
        )

    if target_status:
        st_low = re.sub(r"\s+", " ", target_status.strip().lower())
        if needs_in_progress_first and st_low != "in progress":
            errors.append(
                f"Sequential Status Guard: Remote ClickUp status is still pre-dev; must transition through `in progress` BEFORE `{target_status}`."
            )
        if st_low in ("internal reviewed/merged", "internal code review", "internal code review/merge"):
            low_txt = text.lower()
            if not any(h in low_txt for h in ("pull request:", "link pr:", "pr link:")):
                errors.append("Missing mandatory changelog section `Pull Request:` (or `Link PR:`).")
            if not any(h in low_txt for h in ("scope:", "scope implemented in this pr:", "main changes:")):
                errors.append("Missing mandatory changelog section `Scope:`.")
            if not any(h in low_txt for h in ("review focus:", "please review focus on:")):
                errors.append("Missing mandatory changelog section `Review focus:`.")

    review_cfg = resolve_review_settings(p.parents[4] if len(p.parents) > 4 else None)
    max_lines = int(review_cfg.get("tracker_max_lines") or review_cfg.get("clickup_max_lines") or 15)
    len_warn = clickup_length_warning(text, max_lines)
    if len_warn and warnings_out is not None:
        warnings_out.append(len_warn)

    if findings_file is not None:
        doc = load_findings(findings_file)
        prev_doc = None
        if prev_findings_file is not None:
            prev_doc = load_findings(prev_findings_file)
        elif doc.get("iid") and doc.get("round") and int(doc["round"]) > 1:
            prev_p = latest_prior_findings(Path(findings_file).resolve().parent, int(doc["iid"]), before_round=int(doc["round"]))
            if prev_p:
                prev_doc = load_findings(prev_p)
        f_errs, f_warns = validate_findings(
            doc,
            prev_doc=prev_doc,
            must_fix_soft_cap=int(review_cfg.get("must_fix_soft_cap") or 5),
            require_critical_security=require_critical_security,
        )
        errors.extend(f_errs)
        if warnings_out is not None:
            warnings_out.extend(f_warns)
        errors.extend(check_channel_draft(doc, text, channel="clickup"))

    return (len(errors) == 0), errors


def scaffold_standalone_draft(
    kind: str,
    repo_dir: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    iid: Optional[int] = None,
    round_num: int = 1,
    target_branch: str = "",
    short_sha: str = "",
    checks_summary: str = "",
    scope_lines: Optional[List[str]] = None,
    notes_lines: Optional[List[str]] = None,
    overwrite: bool = False,
    findings_file: Optional[Path] = None,
    runtime_note: str = "",
    language: str = "",
    verdict: str = "",
) -> Path:
    """
    Scaffold `findings` or PR comment drafts (`review`, `re-review`, `approved`) WITHOUT
    requiring ClickUp or `task-sync-tool`. Writes into `out_dir` or `<repo>/.cr/pr_<iid>/changelog/`.
    """
    if out_dir:
        c_dir = Path(out_dir).expanduser().resolve()
        probes_dir = c_dir.parent / ".probes"
    else:
        artifacts_root = resolve_review_artifacts_dir(repo_dir=repo_dir, iid=iid)
        c_dir = artifacts_root / "changelog"
        probes_dir = artifacts_root / ".probes"
    c_dir.mkdir(parents=True, exist_ok=True)
    mr_tag = f"mr{iid}" if iid else "pr"

    review_cfg = resolve_review_settings(repo_dir)
    resolved_lang = (language or str(review_cfg.get("comment_language") or "")).strip() or "en"

    if kind == "findings":
        r_num = max(1, round_num)
        prev_doc = None
        if iid and r_num > 1:
            prev_p = latest_prior_findings(c_dir, iid, before_round=r_num)
            if prev_p:
                prev_doc = load_findings(prev_p)
        receipt = None
        if probes_dir.is_dir():
            pat = f"mr_{iid}_verify_*.json" if iid else "*verify_*.json"
            pfs = sorted(probes_dir.glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
            if pfs:
                try:
                    receipt = json.loads(pfs[0].read_text(encoding="utf-8"))
                except Exception:
                    receipt = None
        return scaffold_findings_file(
            c_dir,
            iid=iid or 0,
            round_num=r_num,
            short_sha=short_sha or "HEAD",
            receipt=receipt,
            prev_doc=prev_doc,
            language=resolved_lang,
            overwrite=overwrite,
        )

    doc: Optional[Dict[str, Any]] = load_findings(findings_file) if findings_file else None
    if kind == "review":
        out_path = c_dir / f"{mr_tag}_review.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=1)
        else:
            content = render_resource_template(
                "pr_review.md",
                {"checks_summary": checks_summary or "quality gate, merge check"},
            )
    elif kind == "re-review":
        r_num = max(2, round_num)
        out_path = c_dir / f"{mr_tag}_review_r{r_num}.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=r_num)
        else:
            content = render_resource_template(
                "pr_re_review.md",
                {
                    "round_num": str(r_num),
                    "short_sha": short_sha or "HEAD",
                    "checks_summary": checks_summary or "quality gate, merge check",
                },
            )
    elif kind == "approved":
        out_path = c_dir / f"{mr_tag}_approved.md"
        if doc is not None:
            content = render_gitlab_markdown(doc, target_branch=target_branch, round_num=round_num)
        else:
            v_str = verdict or "APPROVED"
            rt_str = runtime_note or "N/A"
            resolved_bullets = "\n".join(f"- {s}" for s in (scope_lines or ["All review items verified and resolved."]))
            notes_block = ""
            if notes_lines:
                notes_block = "\n\n**Pre-release / Deployment Notes:**\n" + "\n".join(f"- {n}" for n in notes_lines)
            content = render_resource_template(
                "pr_approved.md",
                {
                    "verdict": v_str,
                    "runtime_note": rt_str,
                    "checks_summary": checks_summary or "quality gate, merge check",
                    "short_sha": short_sha or "HEAD",
                    "resolved_bullets": resolved_bullets,
                    "target_branch": target_branch or "target",
                    "notes_block": notes_block,
                },
            )
    else:
        raise ValueError(
            f"Draft kind {kind!r} requires a ClickUp task folder (`tasks/<TASK_ID>/`). "
            "Standalone mode supports: findings, review, re-review, approved."
        )

    if out_path.exists() and not overwrite:
        return out_path
    out_path.write_text(content, encoding="utf-8")
    return out_path


def post_clickup_update(
    task_id: str,
    comment_file: Path,
    target_status: Optional[str] = None,
    attach_files: Optional[str] = None,
    repo_dir: Optional[Path] = None,
    findings_file: Optional[Path] = None,
    require_critical_security: bool = False,
) -> Dict[str, Any]:
    """Validate draft against all governance gates, then execute `task_sync.py`."""
    ts_script = _get_task_sync_script()
    if not ts_script:
        raise FileNotFoundError(
            "task_sync.py not found. Set TASK_SYNC_ROOT or configure `task_sync_root` in config/local.json."
        )

    snapshot = inspect_clickup_task(task_id, repo_dir=repo_dir, do_sync=True)
    ok, errs = validate_clickup_draft(
        comment_file,
        target_status=target_status,
        is_mr_dedicate=snapshot["is_mr_dedicate"],
        needs_in_progress_first=snapshot["needs_in_progress_first"],
        findings_file=findings_file,
        require_critical_security=require_critical_security,
    )
    if not ok:
        raise ValueError("ClickUp pre-flight validation failed:\n- " + "\n- ".join(errs))

    cmd = [sys.executable, str(ts_script), "--task", task_id]
    if target_status:
        cmd.extend(["--status", target_status])
    cmd.extend(["--comment-file", str(Path(comment_file).resolve())])
    if attach_files:
        cmd.extend(["--attach", attach_files])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    output = mask_secrets((proc.stdout + "\n" + proc.stderr).strip())
    if proc.returncode != 0:
        raise RuntimeError(f"task_sync.py exited with code {proc.returncode}:\n{output}")

    return {
        "posted": True,
        "task_id": task_id,
        "status_updated_to": target_status,
        "comment_file": str(Path(comment_file).resolve()),
        "output": output[-1200:],
    }


# Provider-agnostic aliases
sync_tracker_task = sync_clickup_task
inspect_tracker_task = inspect_clickup_task
validate_tracker_draft = validate_clickup_draft
post_tracker_update = post_clickup_update
