#!/usr/bin/env python3
"""
Multi-Provider Pull Request / Merge Request Client (`scripts/pr_clients.py`).

Keeps GitLab (`GitLabClient` in `scripts/gitlab_cdp.py`) as the default provider while
providing uniform inspect, deduplicated comment, SHA-locked approve+merge (preserving
source branch by default), and post-merge verification for:
- GitHub (`GITHUB_TOKEN` / `GH_TOKEN` / `<credentials_dir>/github/*`, or `gh` CLI fallback)
- Bitbucket Cloud (`BITBUCKET_TOKEN` or `BITBUCKET_USERNAME` + `BITBUCKET_APP_PASSWORD` / `<credentials_dir>/bitbucket/*`)

Stdlib only (Python 3.10+).
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Dict, Iterator, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from env_paths import resolve_credentials_dir
from findings import mask_secrets
from gitlab_cdp import (
    GitLabAuthRequiredError,
    GitLabClient,
    GitLabSafetyLockError,
    validate_markdown_text,
)
from repo_resolver import ParsedPRUrl, parse_pr_url


PRAuthRequiredError = GitLabAuthRequiredError
PRSafetyLockError = GitLabSafetyLockError

_SHA_IN_NOTE_RE = re.compile(r"`([0-9a-f]{7,40})`")
_VERDICT_NOTE_MARKERS = ("verdict:", "must fix", "must-fix", "request changes", "round ")


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _read_provider_credential_file(provider: str) -> Optional[str]:
    cred_dir = resolve_credentials_dir(provider)
    if not cred_dir or not cred_dir.is_dir():
        return None
    for f in sorted(cred_dir.iterdir()):
        if not f.is_file() or f.name.startswith("."):
            continue
        raw = f.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            continue
        if f.suffix == ".json":
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    for k in ("token", "access_token", "app_password", "password"):
                        if data.get(k):
                            if provider == "bitbucket" and data.get("username") and k in ("app_password", "password"):
                                return f"{data['username']}:{data[k]}"
                            return str(data[k]).strip()
            except Exception:
                pass
        first_line = raw.splitlines()[0].strip()
        if first_line:
            return first_line
    return None


def _extract_last_reviewed_sha(notes: List[Dict[str, Any]]) -> Optional[str]:
    last_sha: Optional[str] = None
    for n in notes:
        body = str(n.get("body") or "")
        if any(k in body.lower() for k in _VERDICT_NOTE_MARKERS):
            m = _SHA_IN_NOTE_RE.search(body)
            if m:
                last_sha = m.group(1)
    return last_sha


def _is_duplicate_comment(clean_body: str, existing_notes: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    norm_target = _norm_ws(clean_body)
    for n in reversed(existing_notes):
        if _norm_ws(str(n.get("body") or "")) == norm_target:
            return n
    return None


class GitHubClient:
    """GitHub PR client using REST API v3 (`GITHUB_TOKEN`/`GH_TOKEN`) with `gh` CLI fallback."""

    def __init__(self, pr: ParsedPRUrl):
        self.mr = pr
        self.token: Optional[str] = (
            os.environ.get("GITHUB_TOKEN")
            or os.environ.get("GH_TOKEN")
            or _read_provider_credential_file("github")
        )
        self.use_gh_cli = not bool(self.token) and bool(shutil.which("gh"))
        if pr.host == "github.com":
            self.api_base = "https://api.github.com"
        else:
            self.api_base = f"{pr.origin}/api/v3"

    @contextmanager
    def session(self) -> Iterator["GitHubClient"]:
        if not self.token and not self.use_gh_cli:
            raise PRAuthRequiredError(
                "GitHub authentication required: set `GITHUB_TOKEN`/`GH_TOKEN`, add a token file under "
                "`<credentials_dir>/github/`, or authenticate `gh auth login`."
            )
        yield self

    def request_api(
        self,
        method: str,
        api_path: str,
        body: Optional[dict] = None,
    ) -> Tuple[int, Any]:
        if self.token:
            url = f"{self.api_base}{api_path}"
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "pr-code-review",
            }
            data = None
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    return resp.status, (json.loads(raw) if raw.strip() else {})
            except urllib.error.HTTPError as e:
                raw = e.read().decode("utf-8", errors="replace")
                try:
                    return e.code, json.loads(raw)
                except Exception:
                    return e.code, raw
            except Exception as e:
                return 0, str(e)

        # `gh api` fallback when no explicit token env/file is present
        cmd = ["gh", "api", "--hostname", self.mr.host, "-X", method.upper(), api_path]
        stdin_data: Optional[str] = None
        if body is not None:
            cmd.extend(["--input", "-"])
            stdin_data = json.dumps(body)
        proc = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, timeout=30)
        raw_out = (proc.stdout or "").strip()
        if proc.returncode != 0:
            err_txt = (proc.stderr or raw_out or f"gh api exited {proc.returncode}").strip()
            if "authentication" in err_txt.lower() or "401" in err_txt:
                raise PRAuthRequiredError(mask_secrets(err_txt))
            m_http = re.search(r"HTTP\s+(\d{3})", err_txt)
            code = int(m_http.group(1)) if m_http else 500
            return code, err_txt
        try:
            return 200, (json.loads(raw_out) if raw_out else {})
        except Exception:
            return 200, raw_out

    def _repo_path(self, suffix: str = "") -> str:
        return f"/repos/{self.mr.project_path}{suffix}"

    def inspect_mr(self) -> Dict[str, Any]:
        with self.session():
            st_pr, pr_data = self.request_api("GET", self._repo_path(f"/pulls/{self.mr.iid}"))
            if st_pr >= 400 or not isinstance(pr_data, dict):
                if st_pr in (401, 403):
                    raise PRAuthRequiredError(mask_secrets(f"GitHub auth failed (HTTP {st_pr}): {pr_data}"))
                raise RuntimeError(mask_secrets(f"GitHub GET PR #{self.mr.iid} failed (HTTP {st_pr}): {pr_data}"))

            st_notes, notes_data = self.request_api(
                "GET", self._repo_path(f"/issues/{self.mr.iid}/comments?per_page=100")
            )
            st_rev, rev_data = self.request_api(
                "GET", self._repo_path(f"/pulls/{self.mr.iid}/reviews?per_page=100")
            )

        notes_list = notes_data if (st_notes < 400 and isinstance(notes_data, list)) else []
        reviews_list = rev_data if (st_rev < 400 and isinstance(rev_data, list)) else []

        human_notes: List[Dict[str, Any]] = []
        for n in notes_list:
            if not isinstance(n, dict):
                continue
            user = n.get("user") or {}
            body = n.get("body") or ""
            human_notes.append(
                {
                    "id": n.get("id"),
                    "author": user.get("login") or "",
                    "created_at": n.get("created_at"),
                    "note_url": n.get("html_url") or f"{self.mr.web_url}#issuecomment-{n.get('id')}",
                    "body_preview": body[:300],
                    "body": body,
                }
            )

        approved_by: List[str] = []
        for rv in reviews_list:
            if not isinstance(rv, dict):
                continue
            if str(rv.get("state") or "").upper() == "APPROVED":
                login = (rv.get("user") or {}).get("login") or ""
                if login and login not in approved_by:
                    approved_by.append(login)

        raw_state = str(pr_data.get("state") or "").lower()
        merged = bool(pr_data.get("merged") or pr_data.get("merged_at"))
        norm_state = "merged" if merged else ("opened" if raw_state == "open" else raw_state)
        head_obj = pr_data.get("head") or {}
        base_obj = pr_data.get("base") or {}
        user_obj = pr_data.get("user") or {}

        return {
            "provider": "github",
            "iid": pr_data.get("number") or self.mr.iid,
            "web_url": pr_data.get("html_url") or self.mr.web_url,
            "title": pr_data.get("title") or "",
            "description": pr_data.get("body") or "",
            "state": norm_state,
            "author": user_obj.get("login") or "",
            "author_name": user_obj.get("login") or "",
            "source_branch": head_obj.get("ref") or "",
            "target_branch": base_obj.get("ref") or "",
            "head_sha": head_obj.get("sha") or "",
            "merge_commit_sha": pr_data.get("merge_commit_sha"),
            "has_conflicts": pr_data.get("mergeable") is False,
            "merge_status": str(pr_data.get("mergeable_state") or ""),
            "detailed_merge_status": str(pr_data.get("mergeable_state") or ""),
            "force_remove_source_branch": False,
            "approved": bool(approved_by),
            "approved_by": approved_by,
            "last_reviewed_sha": _extract_last_reviewed_sha(human_notes),
            "human_notes_count": len(human_notes),
            "human_notes": [{k: v for k, v in hn.items() if k != "body"} for hn in human_notes[-15:]],
            "_raw_human_notes": human_notes,
        }

    def post_comment_text(self, body: str, existing_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        clean_body = validate_markdown_text(body, source_label="inline comment")
        with self.session():
            info = existing_info if existing_info is not None else self.inspect_mr()
            dup = _is_duplicate_comment(clean_body, info.get("_raw_human_notes") or [])
            if dup:
                return {"deduplicated": True, "id": dup.get("id"), "note_url": dup.get("note_url")}

            st, resp = self.request_api(
                "POST",
                self._repo_path(f"/issues/{self.mr.iid}/comments"),
                {"body": clean_body},
            )
            if st >= 400 or not isinstance(resp, dict):
                raise RuntimeError(mask_secrets(f"GitHub POST PR comment failed (HTTP {st}): {resp}"))
            return {
                "deduplicated": False,
                "id": resp.get("id"),
                "note_url": resp.get("html_url") or f"{self.mr.web_url}#issuecomment-{resp.get('id')}",
            }

    def approve_and_merge(
        self,
        *,
        approved_comment_file: Optional[Path] = None,
        comment_text: Optional[str] = None,
        lgtm: bool = False,
        expect_sha: Optional[str] = None,
        delete_source_branch: bool = False,
    ) -> Dict[str, Any]:
        final_comment: Optional[str] = None
        if approved_comment_file:
            final_comment = validate_markdown_text(
                Path(approved_comment_file).expanduser().resolve().read_text(encoding="utf-8"),
                source_label=str(approved_comment_file),
            )
        elif comment_text:
            final_comment = validate_markdown_text(comment_text, source_label="--comment-text")
        elif lgtm:
            final_comment = "LGTM"

        with self.session():
            info = self.inspect_mr()
            if info["state"] != "opened":
                raise PRSafetyLockError(f"PR #{self.mr.iid} is '{info['state']}' (expected 'opened').")
            if info["has_conflicts"]:
                raise PRSafetyLockError(f"PR #{self.mr.iid} has merge conflicts.")

            live_sha = info["head_sha"]
            if expect_sha and not live_sha.lower().startswith(expect_sha.strip().lower()):
                raise PRSafetyLockError(
                    f"Remote HEAD SHA changed since review! Expected '{expect_sha}', got '{live_sha}'."
                )

            comment_res: Optional[Dict[str, Any]] = None
            if final_comment:
                comment_res = self.post_comment_text(final_comment, existing_info=info)

            st_app, app_resp = self.request_api(
                "POST",
                self._repo_path(f"/pulls/{self.mr.iid}/reviews"),
                {"event": "APPROVE"},
            )
            approved_ok = st_app < 400
            if st_app >= 400 and st_app not in (422, 403):
                raise RuntimeError(mask_secrets(f"GitHub POST /reviews failed on PR #{self.mr.iid} (HTTP {st_app}): {app_resp}"))

            st_m, m_resp = self.request_api(
                "PUT",
                self._repo_path(f"/pulls/{self.mr.iid}/merge"),
                {"sha": live_sha},
            )
            if st_m >= 400 or not isinstance(m_resp, dict):
                raise RuntimeError(mask_secrets(f"GitHub PUT /merge failed on PR #{self.mr.iid} (HTTP {st_m}): {m_resp}"))

            merge_commit_sha = m_resp.get("sha")
            source_branch_still_exists: Optional[bool] = None
            if info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                if delete_source_branch:
                    self.request_api("DELETE", self._repo_path(f"/git/refs/heads/{enc_br}"))
                st_br, _ = self.request_api("GET", self._repo_path(f"/git/ref/heads/{enc_br}"))
                source_branch_still_exists = (st_br == 200)

            return {
                "mr_url": self.mr.web_url,
                "iid": self.mr.iid,
                "source_branch": info["source_branch"],
                "target_branch": info["target_branch"],
                "reviewed_head_sha": live_sha,
                "state": "merged" if m_resp.get("merged", True) else info["state"],
                "merge_commit_sha": merge_commit_sha,
                "approved": approved_ok,
                "source_branch_flag_unchecked": True,
                "source_branch_preserved": not bool(delete_source_branch),
                "source_branch_still_exists": source_branch_still_exists,
                "comment": comment_res,
            }

    def verify_merge(self, expect_sha: str, require_source_branch: bool = True) -> Dict[str, Any]:
        with self.session():
            info = self.inspect_mr()
            errors: List[str] = []
            if info["state"] != "merged":
                errors.append(f"PR #{self.mr.iid} state is '{info['state']}', expected 'merged'.")

            exp = (expect_sha or "").strip().lower()
            mr_head_sha = (info.get("head_sha") or "").strip()
            merge_commit_sha = (info.get("merge_commit_sha") or "").strip()
            parent_ids: List[str] = []

            if merge_commit_sha:
                st_c, c_data = self.request_api("GET", self._repo_path(f"/commits/{merge_commit_sha}"))
                if st_c < 400 and isinstance(c_data, dict):
                    parent_ids = [str(p.get("sha") or "") for p in (c_data.get("parents") or []) if isinstance(p, dict)]

            if not exp:
                sha_verified = False
                errors.append("Missing --expect-sha.")
            elif merge_commit_sha and parent_ids:
                in_parents = merge_commit_sha.lower().startswith(exp) or any(p.lower().startswith(exp) for p in parent_ids)
                head_ok = (not mr_head_sha) or mr_head_sha.lower().startswith(exp)
                sha_verified = in_parents and head_ok
            elif merge_commit_sha:
                sha_verified = merge_commit_sha.lower().startswith(exp) or mr_head_sha.lower().startswith(exp)
            else:
                sha_verified = mr_head_sha.lower().startswith(exp)

            if exp and not sha_verified:
                errors.append(
                    f"SHA verification failed: expected '{expect_sha}', got PR head '{mr_head_sha[:12]}', "
                    f"merge commit '{merge_commit_sha[:12]}'."
                )

            source_branch_still_exists: Optional[bool] = None
            if require_source_branch and info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                st_br, _ = self.request_api("GET", self._repo_path(f"/git/ref/heads/{enc_br}"))
                source_branch_still_exists = (st_br == 200)
                if not source_branch_still_exists:
                    errors.append(f"Source branch '{info['source_branch']}' was deleted or not found on remote.")

            return {
                "ok": len(errors) == 0,
                "mr_url": self.mr.web_url,
                "iid": self.mr.iid,
                "state": info["state"],
                "expect_sha": expect_sha,
                "mr_head_sha": mr_head_sha,
                "merge_commit_sha": merge_commit_sha or None,
                "merge_parent_ids": parent_ids,
                "sha_verified": sha_verified,
                "source_branch": info.get("source_branch") or "",
                "source_branch_still_exists": source_branch_still_exists,
                "errors": errors,
            }


class BitbucketClient:
    """Bitbucket Cloud REST API v2.0 PR client."""

    def __init__(self, pr: ParsedPRUrl):
        self.mr = pr
        self.token: Optional[str] = os.environ.get("BITBUCKET_TOKEN")
        self.basic_pair: Optional[str] = None
        user = os.environ.get("BITBUCKET_USERNAME") or ""
        app_pw = os.environ.get("BITBUCKET_APP_PASSWORD") or ""
        if user and app_pw:
            self.basic_pair = f"{user}:{app_pw}"
        elif not self.token:
            cred = _read_provider_credential_file("bitbucket")
            if cred:
                if ":" in cred:
                    self.basic_pair = cred
                else:
                    self.token = cred
        self.api_base = "https://api.bitbucket.org/2.0"

    @contextmanager
    def session(self) -> Iterator["BitbucketClient"]:
        if not self.token and not self.basic_pair:
            raise PRAuthRequiredError(
                "Bitbucket authentication required: set `BITBUCKET_TOKEN` (or `BITBUCKET_USERNAME` + "
                "`BITBUCKET_APP_PASSWORD`) or add credentials under `<credentials_dir>/bitbucket/`."
            )
        yield self

    def request_api(
        self,
        method: str,
        api_path: str,
        body: Optional[dict] = None,
    ) -> Tuple[int, Any]:
        url = f"{self.api_base}{api_path}"
        headers = {"Accept": "application/json", "User-Agent": "pr-code-review"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self.basic_pair:
            b64 = base64.b64encode(self.basic_pair.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {b64}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, raw
        except Exception as e:
            return 0, str(e)

    def _repo_path(self, suffix: str = "") -> str:
        return f"/repositories/{self.mr.project_path}{suffix}"

    def inspect_mr(self) -> Dict[str, Any]:
        with self.session():
            st_pr, pr_data = self.request_api("GET", self._repo_path(f"/pullrequests/{self.mr.iid}"))
            if st_pr >= 400 or not isinstance(pr_data, dict):
                if st_pr in (401, 403):
                    raise PRAuthRequiredError(mask_secrets(f"Bitbucket auth failed (HTTP {st_pr}): {pr_data}"))
                raise RuntimeError(mask_secrets(f"Bitbucket GET PR #{self.mr.iid} failed (HTTP {st_pr}): {pr_data}"))

            st_notes, notes_data = self.request_api(
                "GET", self._repo_path(f"/pullrequests/{self.mr.iid}/comments?pagelen=100")
            )

        values = notes_data.get("values") if (st_notes < 400 and isinstance(notes_data, dict)) else []
        human_notes: List[Dict[str, Any]] = []
        for n in (values or []):
            if not isinstance(n, dict) or n.get("deleted"):
                continue
            body = ((n.get("content") or {}).get("raw")) or ""
            user = n.get("user") or {}
            human_notes.append(
                {
                    "id": n.get("id"),
                    "author": user.get("nickname") or user.get("display_name") or "",
                    "created_at": n.get("created_on"),
                    "note_url": ((n.get("links") or {}).get("html") or {}).get("href") or self.mr.web_url,
                    "body_preview": body[:300],
                    "body": body,
                }
            )

        raw_state = str(pr_data.get("state") or "").upper()
        norm_state = "opened" if raw_state == "OPEN" else raw_state.lower()
        src = pr_data.get("source") or {}
        dst = pr_data.get("destination") or {}
        author_obj = pr_data.get("author") or {}
        participants = pr_data.get("participants") or []
        approved_by = [
            ((p.get("user") or {}).get("nickname") or (p.get("user") or {}).get("display_name") or "")
            for p in participants
            if isinstance(p, dict) and p.get("approved")
        ]

        return {
            "provider": "bitbucket",
            "iid": pr_data.get("id") or self.mr.iid,
            "web_url": ((pr_data.get("links") or {}).get("html") or {}).get("href") or self.mr.web_url,
            "title": pr_data.get("title") or "",
            "description": pr_data.get("description") or "",
            "state": norm_state,
            "author": author_obj.get("nickname") or author_obj.get("display_name") or "",
            "author_name": author_obj.get("display_name") or "",
            "source_branch": (src.get("branch") or {}).get("name") or "",
            "target_branch": (dst.get("branch") or {}).get("name") or "",
            "head_sha": (src.get("commit") or {}).get("hash") or "",
            "merge_commit_sha": (pr_data.get("merge_commit") or {}).get("hash"),
            "has_conflicts": False,
            "merge_status": raw_state.lower(),
            "detailed_merge_status": raw_state.lower(),
            "force_remove_source_branch": bool(pr_data.get("close_source_branch")),
            "approved": bool(approved_by),
            "approved_by": [a for a in approved_by if a],
            "last_reviewed_sha": _extract_last_reviewed_sha(human_notes),
            "human_notes_count": len(human_notes),
            "human_notes": [{k: v for k, v in hn.items() if k != "body"} for hn in human_notes[-15:]],
            "_raw_human_notes": human_notes,
        }

    def post_comment_text(self, body: str, existing_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        clean_body = validate_markdown_text(body, source_label="inline comment")
        with self.session():
            info = existing_info if existing_info is not None else self.inspect_mr()
            dup = _is_duplicate_comment(clean_body, info.get("_raw_human_notes") or [])
            if dup:
                return {"deduplicated": True, "id": dup.get("id"), "note_url": dup.get("note_url")}

            st, resp = self.request_api(
                "POST",
                self._repo_path(f"/pullrequests/{self.mr.iid}/comments"),
                {"content": {"raw": clean_body}},
            )
            if st >= 400 or not isinstance(resp, dict):
                raise RuntimeError(mask_secrets(f"Bitbucket POST PR comment failed (HTTP {st}): {resp}"))
            return {
                "deduplicated": False,
                "id": resp.get("id"),
                "note_url": ((resp.get("links") or {}).get("html") or {}).get("href") or self.mr.web_url,
            }

    def approve_and_merge(
        self,
        *,
        approved_comment_file: Optional[Path] = None,
        comment_text: Optional[str] = None,
        lgtm: bool = False,
        expect_sha: Optional[str] = None,
        delete_source_branch: bool = False,
    ) -> Dict[str, Any]:
        final_comment: Optional[str] = None
        if approved_comment_file:
            final_comment = validate_markdown_text(
                Path(approved_comment_file).expanduser().resolve().read_text(encoding="utf-8"),
                source_label=str(approved_comment_file),
            )
        elif comment_text:
            final_comment = validate_markdown_text(comment_text, source_label="--comment-text")
        elif lgtm:
            final_comment = "LGTM"

        with self.session():
            info = self.inspect_mr()
            if info["state"] != "opened":
                raise PRSafetyLockError(f"PR #{self.mr.iid} is '{info['state']}' (expected 'opened').")
            live_sha = info["head_sha"]
            if expect_sha and not live_sha.lower().startswith(expect_sha.strip().lower()):
                raise PRSafetyLockError(
                    f"Remote HEAD SHA changed since review! Expected '{expect_sha}', got '{live_sha}'."
                )

            comment_res: Optional[Dict[str, Any]] = None
            if final_comment:
                comment_res = self.post_comment_text(final_comment, existing_info=info)

            st_app, _ = self.request_api("POST", self._repo_path(f"/pullrequests/{self.mr.iid}/approve"))
            approved_ok = st_app < 400

            st_m, m_resp = self.request_api(
                "POST",
                self._repo_path(f"/pullrequests/{self.mr.iid}/merge"),
                {"close_source_branch": bool(delete_source_branch)},
            )
            if st_m >= 400 or not isinstance(m_resp, dict):
                raise RuntimeError(mask_secrets(f"Bitbucket POST /merge failed on PR #{self.mr.iid} (HTTP {st_m}): {m_resp}"))

            merge_commit_sha = (m_resp.get("merge_commit") or {}).get("hash")
            source_branch_still_exists: Optional[bool] = None
            if not delete_source_branch and info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                st_br, _ = self.request_api("GET", self._repo_path(f"/refs/branches/{enc_br}"))
                source_branch_still_exists = (st_br == 200)

            return {
                "mr_url": self.mr.web_url,
                "iid": self.mr.iid,
                "source_branch": info["source_branch"],
                "target_branch": info["target_branch"],
                "reviewed_head_sha": live_sha,
                "state": str(m_resp.get("state") or "MERGED").lower(),
                "merge_commit_sha": merge_commit_sha,
                "approved": approved_ok,
                "source_branch_flag_unchecked": True,
                "source_branch_preserved": not bool(delete_source_branch),
                "source_branch_still_exists": source_branch_still_exists,
                "comment": comment_res,
            }

    def verify_merge(self, expect_sha: str, require_source_branch: bool = True) -> Dict[str, Any]:
        with self.session():
            info = self.inspect_mr()
            errors: List[str] = []
            if info["state"] != "merged":
                errors.append(f"PR #{self.mr.iid} state is '{info['state']}', expected 'merged'.")

            exp = (expect_sha or "").strip().lower()
            mr_head_sha = (info.get("head_sha") or "").strip()
            merge_commit_sha = (info.get("merge_commit_sha") or "").strip()
            sha_verified = bool(exp) and (
                merge_commit_sha.lower().startswith(exp) or mr_head_sha.lower().startswith(exp)
            )
            if not exp:
                errors.append("Missing --expect-sha.")
            elif not sha_verified:
                errors.append(
                    f"SHA verification failed: expected '{expect_sha}', got PR head '{mr_head_sha[:12]}', "
                    f"merge commit '{merge_commit_sha[:12]}'."
                )

            source_branch_still_exists: Optional[bool] = None
            if require_source_branch and info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                st_br, _ = self.request_api("GET", self._repo_path(f"/refs/branches/{enc_br}"))
                source_branch_still_exists = (st_br == 200)
                if not source_branch_still_exists:
                    errors.append(f"Source branch '{info['source_branch']}' was deleted or not found on remote.")

            return {
                "ok": len(errors) == 0,
                "mr_url": self.mr.web_url,
                "iid": self.mr.iid,
                "state": info["state"],
                "expect_sha": expect_sha,
                "mr_head_sha": mr_head_sha,
                "merge_commit_sha": merge_commit_sha or None,
                "merge_parent_ids": [],
                "sha_verified": sha_verified,
                "source_branch": info.get("source_branch") or "",
                "source_branch_still_exists": source_branch_still_exists,
                "errors": errors,
            }


def build_pr_client(pr_url_or_parsed: Any) -> Any:
    """Instantiate the matching PR/MR client (`gitlab` default, `github`, or `bitbucket`)."""
    parsed = pr_url_or_parsed if isinstance(pr_url_or_parsed, ParsedPRUrl) else parse_pr_url(str(pr_url_or_parsed))
    if not parsed:
        raise ValueError(f"Unsupported MR/PR URL: {pr_url_or_parsed!r}")
    if parsed.provider == "gitlab":
        return GitLabClient(parsed)
    if parsed.provider == "github":
        return GitHubClient(parsed)
    if parsed.provider == "bitbucket":
        return BitbucketClient(parsed)
    raise ValueError(f"Unsupported PR provider: {parsed.provider!r}")
