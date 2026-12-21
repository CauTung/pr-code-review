#!/usr/bin/env python3
"""
Deterministic Zero-LLM PR Browser CDP & GitLab Client (`scripts/pr_cdp.py`).

Dual-Transport Architecture:
1. Direct GitLab REST API v4 (`PRIVATE-TOKEN`) if `GITLAB_TOKEN` env var or
   `<credentials_dir>/gitlab/*` exists (0 Chrome overhead).
2. Headless Chrome Raw WebSocket CDP (zero pip/npm dependencies) reusing a dedicated
   persistent browser profile (Gemini default `~/.gemini/browser-profiles/pr-code-review`,
   or `~/.config/pr-code-review/browser-profile` / `CR_BROWSER_PROFILE_DIR` outside Gemini) to issue
   batched authenticated same-origin `/api/v4/...` requests using `_gitlab_session` + `X-CSRF-Token`.

Enforces:
- Optional comment posting (`--file`, `--comment-text`, `--lgtm`, or skip completely) with deduplication
- `--expect-sha` lock before Approve & Merge
- Explicit pre-merge unchecking of `"Delete source branch"` (`PUT remove_source_branch=false` when set)
  + `should_remove_source_branch: false` + post-merge branch existence check
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from env_paths import (
    load_local_config,
    load_task_sync_config,
    resolve_chrome_bin,
    resolve_credentials_dir,
    resolve_default_gitlab_origin,
    resolve_review_chrome_profile_dir,
    resolve_system_chrome_user_data_dir,
    resolve_task_sync_root,
)
from findings import mask_secrets
from repo_resolver import ParsedPRUrl, parse_pr_url

PROFILE_DIR = resolve_review_chrome_profile_dir()
DAEMON_STATE_FILE = PROFILE_DIR / ".chrome_daemon.json"

UNREPLACED_PLACEHOLDER_RE = re.compile(
    r"(?:<(?:short_sha|file_path|line_range|target_branch|source_branch|quality_command|MR_URL|dev_mention|pm_mention|TODO)[^>]*>"
    r"|\{(?:link_pr|scope|main_changes|review_focus)\})"
)


class GitLabAuthRequiredError(RuntimeError):
    """Raised when neither API token nor logged-in Chrome GitLab session is valid."""


class GitLabSafetyLockError(RuntimeError):
    """Raised when SHA mismatch, merge conflict, or invalid MR state blocks merge."""


# ---------------------------------------------------------------------------
# Low-level Zero-Dependency Raw WebSocket CDP Client
# ---------------------------------------------------------------------------


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _build_chrome_env() -> dict:
    env = os.environ.copy()
    if sys.platform.startswith("linux") and not env.get("DBUS_SESSION_BUS_ADDRESS"):
        bus = Path(f"/run/user/{os.getuid()}/bus")
        if bus.exists():
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    return env


class RawCDPSession:
    """Minimal RFC-6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: int = 30):
        self.ws_url = ws_url
        self.timeout = timeout
        self._msg_id = 0
        u = urllib.parse.urlparse(ws_url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {u.path or '/'} HTTP/1.1\r\n"
            f"Host: {u.hostname}:{u.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                self.sock.close()
                raise ConnectionError("CDP WebSocket handshake failed")
            buf += chunk
        self._rem = buf.split(b"\r\n\r\n", 1)[1]

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self) -> "RawCDPSession":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _send_frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        ln = len(data)
        if ln < 126:
            hdr = struct.pack("!BB", 0x80 | opcode, 0x80 | ln)
        elif ln < 65536:
            hdr = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, ln)
        else:
            hdr = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, ln)
        self.sock.sendall(hdr + mask + masked)

    def _read_exact(self, n: int) -> bytes:
        while len(self._rem) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("CDP socket closed unexpectedly")
            self._rem += chunk
        out, self._rem = self._rem[:n], self._rem[n:]
        return out

    def call(self, method: str, params: Optional[dict] = None) -> dict:
        self._msg_id += 1
        target_id = self._msg_id
        payload = json.dumps({"id": target_id, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, payload)

        deadline = time.monotonic() + float(self.timeout)
        chunks: List[bytes] = []
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"CDP call '{method}' timed out after {self.timeout}s waiting for id={target_id}")
                try:
                    self.sock.settimeout(remaining)
                except Exception:
                    pass
                b1, b2 = struct.unpack("!BB", self._read_exact(2))
                fin = bool(b1 & 0x80)
                opcode = b1 & 0x0F
                ln = b2 & 0x7F
                if ln == 126:
                    ln = struct.unpack("!H", self._read_exact(2))[0]
                elif ln == 127:
                    ln = struct.unpack("!Q", self._read_exact(8))[0]
                if b2 & 0x80:
                    m = self._read_exact(4)
                    frame_data = bytes(b ^ m[i & 3] for i, b in enumerate(self._read_exact(ln)))
                else:
                    frame_data = self._read_exact(ln)

                if opcode == 0x9:
                    self._send_frame(0xA, frame_data)
                    continue
                if opcode == 0x8:
                    raise ConnectionError("CDP WebSocket closed by Chrome")
                if opcode in (0x0, 0x1):
                    chunks.append(frame_data)
                    if fin:
                        raw = b"".join(chunks)
                        chunks = []
                        msg = json.loads(raw.decode("utf-8", errors="replace"))
                        if msg.get("id") == target_id:
                            if "error" in msg:
                                raise RuntimeError(f"CDP error calling {method}: {msg['error']}")
                            return msg.get("result") or {}
        finally:
            try:
                self.sock.settimeout(self.timeout)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Dedicated Chrome Profile & Headless Daemon Management
# ---------------------------------------------------------------------------


def _pid_owns_our_profile(pid: int) -> bool:
    if pid <= 0:
        return False
    profile_token = str(PROFILE_DIR)
    if sys.platform.startswith("linux"):
        cmdline_file = Path(f"/proc/{pid}/cmdline")
        if not cmdline_file.exists():
            return False
        try:
            raw = cmdline_file.read_bytes().decode("utf-8", errors="ignore")
            return profile_token in raw
        except Exception:
            return False
    if sys.platform == "darwin":
        try:
            res = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=3,
            )
            return res.returncode == 0 and profile_token in (res.stdout or "")
        except Exception:
            return False
    if sys.platform.startswith("win"):
        try:
            res = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=4,
            )
            return res.returncode == 0 and profile_token.lower() in (res.stdout or "").lower()
        except Exception:
            return False
    return False


def stop_review_chrome_daemon() -> None:
    if DAEMON_STATE_FILE.is_file():
        try:
            info = json.loads(DAEMON_STATE_FILE.read_text(encoding="utf-8"))
            pid = int(info.get("pid") or 0)
            if pid > 0 and _pid_owns_our_profile(pid):
                if sys.platform.startswith("win"):
                    subprocess.run(
                        ["taskkill", "/PID", str(pid), "/T", "/F"],
                        capture_output=True,
                        timeout=5,
                    )
                else:
                    try:
                        os.kill(pid, signal.SIGTERM)
                        time.sleep(0.25)
                        if _pid_owns_our_profile(pid):
                            os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
        except Exception:
            pass
        DAEMON_STATE_FILE.unlink(missing_ok=True)

    for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        lp = PROFILE_DIR / lock_name
        if lp.exists() or lp.is_symlink():
            try:
                lp.unlink()
            except Exception:
                pass


def _default_source_chrome_profile() -> str:
    local_cfg = load_local_config()
    local_prof = str(local_cfg.get("chrome_source_profile") or "").strip()
    if local_prof:
        return local_prof
    ts_cfg = load_task_sync_config()
    prof = (ts_cfg.get("chrome_source_profile") or "").strip()
    return prof or "Default"


def sync_chrome_profile(profile_name: Optional[str] = None, quiet: bool = False) -> bool:
    """Sync browser session cookies/storage from system Chrome into dedicated review profile."""
    prof = (profile_name or _default_source_chrome_profile()).strip()
    sys_root = resolve_system_chrome_user_data_dir()
    src_prof = (sys_root / prof) if sys_root else None

    if not src_prof or not src_prof.is_dir():
        ts_root = resolve_task_sync_root()
        ts_prof = (ts_root / "browser_profile") if ts_root else None
        if ts_prof and (ts_prof / "Default").is_dir():
            sys_root = ts_prof
            src_prof = ts_prof / "Default"
        else:
            if not quiet:
                print("[!] System Chrome profile not found.", file=sys.stderr)
            return False

    stop_review_chrome_daemon()
    dst_default = PROFILE_DIR / "Default"
    dst_default.mkdir(parents=True, exist_ok=True)

    for stale in ("Cookies-wal", "Cookies-shm", "Cookies-journal"):
        (dst_default / stale).unlink(missing_ok=True)

    local_state = sys_root / "Local State"
    if local_state.is_file():
        target_ls = PROFILE_DIR / "Local State"
        shutil.copy2(local_state, target_ls)
        try:
            ls_data = json.loads(target_ls.read_text(encoding="utf-8"))
            if isinstance(ls_data.get("profile"), dict):
                ls_data["profile"]["last_used"] = "Default"
                ls_data["profile"]["last_active_profiles"] = ["Default"]
                target_ls.write_text(json.dumps(ls_data), encoding="utf-8")
        except Exception:
            pass

    for fname in (
        "Cookies",
        "Cookies-wal",
        "Cookies-shm",
        "Preferences",
        "Secure Preferences",
        "Account Web Data",
        "Network Persistent State",
    ):
        s = src_prof / fname
        if s.is_file():
            try:
                shutil.copy2(s, dst_default / fname)
            except Exception:
                pass

    for folder in ("Local Storage", "Session Storage"):
        s = src_prof / folder
        d = dst_default / folder
        if s.is_dir():
            try:
                if d.exists():
                    shutil.rmtree(d)
                shutil.copytree(s, d, ignore=shutil.ignore_patterns("LOCK", "*.lock"))
            except Exception:
                pass

    if not quiet:
        print(f"[OK] Synced Chrome session '{prof}' -> {PROFILE_DIR}")
    return True


def interactive_gitlab_login(gitlab_origin: Optional[str] = None) -> None:
    """Launch visible Chrome window on dedicated review profile for 1-time GitLab SSO/sign-in."""
    origin = (gitlab_origin or resolve_default_gitlab_origin() or "").strip()
    if not origin:
        raise ValueError("Pass `--url https://<your-gitlab-host>` or set `CR_GITLAB_URL` / `default_gitlab_url`.")

    stop_review_chrome_daemon()
    if not (PROFILE_DIR / "Default" / "Cookies").exists():
        sync_chrome_profile(quiet=True)
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    chrome_bin = resolve_chrome_bin()
    login_url = origin.rstrip("/") + "/"
    print(f"[*] Opening Chrome for GitLab sign-in: {login_url}")
    print(">>> Sign in inside the Chrome window, then close Chrome (or press ENTER here) to save session.")
    proc = subprocess.Popen(
        [
            chrome_bin,
            f"--user-data-dir={PROFILE_DIR}",
            "--profile-directory=Default",
            "--no-first-run",
            login_url,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=_build_chrome_env(),
    )
    try:
        while proc.poll() is None:
            if sys.stdin and sys.stdin.isatty() and not sys.platform.startswith("win"):
                rlist, _, _ = select.select([sys.stdin], [], [], 0.5)
                if rlist:
                    sys.stdin.readline()
                    break
            else:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        stop_review_chrome_daemon()
    print(f"[OK] Saved GitLab session in {PROFILE_DIR}")


def _ensure_headless_cdp_port() -> int:
    if DAEMON_STATE_FILE.is_file():
        try:
            info = json.loads(DAEMON_STATE_FILE.read_text(encoding="utf-8"))
            pid = int(info.get("pid") or 0)
            port = int(info.get("port") or 0)
            if pid > 0 and port > 0 and _pid_owns_our_profile(pid):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1.5):
                    return port
        except Exception:
            pass

    if not (PROFILE_DIR / "Default" / "Cookies").exists():
        sync_chrome_profile(quiet=True)

    stop_review_chrome_daemon()
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    port = _get_free_port()
    chrome_bin = resolve_chrome_bin()

    cmd = [
        chrome_bin,
        f"--user-data-dir={PROFILE_DIR}",
        "--profile-directory=Default",
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={port}",
        "about:blank",
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env=_build_chrome_env(),
    )
    DAEMON_STATE_FILE.write_text(json.dumps({"pid": proc.pid, "port": port}), encoding="utf-8")

    deadline = time.time() + 8.0
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1.0):
                return port
        except Exception:
            time.sleep(0.12)
    raise RuntimeError(f"Headless Chrome failed to expose CDP on 127.0.0.1:{port}")


def _get_page_ws_url(port: int, origin_host: str) -> str:
    raw = urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=4).read().decode("utf-8")
    targets = json.loads(raw)
    for t in targets:
        if t.get("type") == "page" and origin_host in (t.get("url") or ""):
            return t["webSocketDebuggerUrl"]
    for t in targets:
        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
            return t["webSocketDebuggerUrl"]
    req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")
    created = json.loads(urllib.request.urlopen(req, timeout=4).read().decode("utf-8"))
    return created["webSocketDebuggerUrl"]


# ---------------------------------------------------------------------------
# Direct Token Discovery (Transport 1)
# ---------------------------------------------------------------------------


def _load_gitlab_token(host: str) -> Optional[str]:
    env_tok = (os.environ.get("GITLAB_TOKEN") or os.environ.get("GITLAB_PRIVATE_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    creds_gl = resolve_credentials_dir("gitlab")
    if not creds_gl or not creds_gl.is_dir():
        return None

    host_prefix = host.split(".")[0].lower()
    candidates = sorted(creds_gl.iterdir())
    prioritized = sorted(
        candidates,
        key=lambda p: (0 if host_prefix in p.name.lower() else 1, p.name),
    )
    for fp in prioritized:
        if not fp.is_file():
            continue
        raw = fp.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            continue
        if fp.suffix == ".json":
            try:
                obj = json.loads(raw)
                tok = (obj.get("token") or obj.get("private_token") or "").strip()
                if tok:
                    return tok
            except Exception:
                continue
        parts = raw.split()
        return parts[-1].strip()
    return None


# ---------------------------------------------------------------------------
# Unified GitLab Client (Direct Token -> Batched Headless Chrome CDP Fallback)
# ---------------------------------------------------------------------------


class GitLabClient:
    def __init__(self, mr_ref: ParsedPRUrl):
        if mr_ref.provider != "gitlab":
            raise ValueError(f"GitLabClient requires a GitLab MR URL, got provider={mr_ref.provider}")
        self.mr = mr_ref
        self.encoded_project = urllib.parse.quote(mr_ref.project_path, safe="")
        self.token = _load_gitlab_token(mr_ref.host)
        self._active_cdp: Optional[RawCDPSession] = None

    def _api_path(self, suffix: str = "") -> str:
        base = f"/api/v4/projects/{self.encoded_project}/merge_requests/{self.mr.iid}"
        return f"{base}{suffix}"

    def _project_api_path(self, suffix: str = "") -> str:
        return f"/api/v4/projects/{self.encoded_project}{suffix}"

    @contextmanager
    def session(self) -> Iterator["GitLabClient"]:
        """Reuse a single persistent CDP WebSocket across multi-step workflows (saves ~2s per action)."""
        if self.token or self._active_cdp is not None:
            yield self
            return

        port = _ensure_headless_cdp_port()
        ws_url = _get_page_ws_url(port, self.mr.host)
        with RawCDPSession(ws_url, timeout=35) as cdp:
            self._prepare_cdp_page(cdp)
            self._active_cdp = cdp
            try:
                yield self
            finally:
                self._active_cdp = None

    def _prepare_cdp_page(self, cdp: RawCDPSession) -> None:
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        loc_eval = cdp.call(
            "Runtime.evaluate",
            {"expression": "window.location.href", "returnByValue": True},
        )
        cur_href = ((loc_eval.get("result") or {}).get("value") or "")
        if not cur_href.startswith(self.mr.origin) or "/users/sign_in" in cur_href:
            cdp.call("Page.navigate", {"url": self.mr.web_url})
            self._wait_page_ready(cdp)

        auth_state = self._check_page_auth(cdp)
        if not auth_state.get("authenticated"):
            if sync_chrome_profile(quiet=True):
                # Reconnect after profile sync
                raise _RetryAfterSyncSignal()
            raise self._build_auth_error()

    def request_api(
        self,
        method: str,
        api_path: str,
        payload: Optional[dict] = None,
    ) -> Tuple[int, Any]:
        """Execute a single GitLab REST API v4 call via Direct Token or Headless Chrome CDP."""
        if self.token:
            status, data = self._request_via_token(method, api_path, payload)
            if status != 401:
                return status, data

        if self._active_cdp is not None:
            return self._eval_fetch_in_page(self._active_cdp, method, api_path, payload)

        try:
            with self.session():
                assert self._active_cdp is not None
                return self._eval_fetch_in_page(self._active_cdp, method, api_path, payload)
        except _RetryAfterSyncSignal:
            port = _ensure_headless_cdp_port()
            ws_url = _get_page_ws_url(port, self.mr.host)
            with RawCDPSession(ws_url, timeout=35) as cdp:
                cdp.call("Page.enable")
                cdp.call("Runtime.enable")
                cdp.call("Page.navigate", {"url": self.mr.web_url})
                self._wait_page_ready(cdp)
                if not self._check_page_auth(cdp).get("authenticated"):
                    raise self._build_auth_error()
                return self._eval_fetch_in_page(cdp, method, api_path, payload)

    def request_api_batch(self, calls: List[Tuple[str, str, Optional[dict]]]) -> List[Tuple[int, Any]]:
        """Execute multiple GitLab API calls concurrently in ONE `Promise.all` over CDP (or sequentially via Token)."""
        if self.token:
            results = [self._request_via_token(m, p, b) for m, p, b in calls]
            if all(st != 401 for st, _ in results):
                return results

        if self._active_cdp is not None:
            return self._eval_batch_fetch_in_page(self._active_cdp, calls)

        try:
            with self.session():
                assert self._active_cdp is not None
                return self._eval_batch_fetch_in_page(self._active_cdp, calls)
        except _RetryAfterSyncSignal:
            port = _ensure_headless_cdp_port()
            ws_url = _get_page_ws_url(port, self.mr.host)
            with RawCDPSession(ws_url, timeout=35) as cdp:
                cdp.call("Page.enable")
                cdp.call("Runtime.enable")
                cdp.call("Page.navigate", {"url": self.mr.web_url})
                self._wait_page_ready(cdp)
                if not self._check_page_auth(cdp).get("authenticated"):
                    raise self._build_auth_error()
                return self._eval_batch_fetch_in_page(cdp, calls)

    def _request_via_token(
        self,
        method: str,
        api_path: str,
        payload: Optional[dict] = None,
    ) -> Tuple[int, Any]:
        url = f"{self.mr.origin}{api_path}"
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "PRIVATE-TOKEN": self.token or "",
            "Accept": "application/json",
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except Exception:
                parsed = {"message": raw}
            return e.code, parsed

    def _wait_page_ready(self, cdp: RawCDPSession, timeout_sec: float = 15.0) -> None:
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            res = cdp.call(
                "Runtime.evaluate",
                {
                    "expression": "({ready: document.readyState, href: location.href, hasCsrf: Boolean(document.querySelector('meta[name=\"csrf-token\"]'))})",
                    "returnByValue": True,
                },
            )
            val = (res.get("result") or {}).get("value") or {}
            if val.get("ready") in ("interactive", "complete") and val.get("href", "").startswith("http"):
                if "/users/sign_in" in val.get("href", "") or val.get("hasCsrf"):
                    time.sleep(0.12)
                    return
            time.sleep(0.15)

    def _check_page_auth(self, cdp: RawCDPSession) -> dict:
        expr = """
        (() => {
          const p = window.location.pathname || '';
          const isLogin = p.startsWith('/users/sign_in') || p.startsWith('/users/auth') || Boolean(document.querySelector('form#new_user, form[action*="/users/sign_in"]'));
          const gonUser = (window.gon && (window.gon.current_user_id || window.gon.current_username)) || null;
          const csrf = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
          return { authenticated: !isLogin && Boolean(gonUser || csrf), pathname: p, username: window.gon?.current_username || null };
        })()
        """
        res = cdp.call("Runtime.evaluate", {"expression": expr, "returnByValue": True})
        return (res.get("result") or {}).get("value") or {"authenticated": False}

    def _eval_fetch_in_page(
        self,
        cdp: RawCDPSession,
        method: str,
        api_path: str,
        payload: Optional[dict],
    ) -> Tuple[int, Any]:
        return self._eval_batch_fetch_in_page(cdp, [(method, api_path, payload)])[0]

    def _eval_batch_fetch_in_page(
        self,
        cdp: RawCDPSession,
        calls: List[Tuple[str, str, Optional[dict]]],
    ) -> List[Tuple[int, Any]]:
        serialized = json.dumps(
            [
                {
                    "method": m.upper(),
                    "path": p,
                    "body": json.dumps(b) if b is not None else None,
                }
                for m, p, b in calls
            ]
        )
        expr = f"""
        (async () => {{
          const csrf = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
          const specs = {serialized};
          return await Promise.all(specs.map(async (s) => {{
            const headers = {{ 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }};
            if (csrf) headers['X-CSRF-Token'] = csrf;
            if (s.body !== null) headers['Content-Type'] = 'application/json';
            const resp = await fetch(s.path, {{
              method: s.method,
              credentials: 'same-origin',
              headers,
              body: s.body
            }});
            const text = await resp.text();
            let data = {{}};
            try {{ data = text ? JSON.parse(text) : {{}}; }} catch (e) {{ data = {{ raw: text }}; }}
            return {{ status: resp.status, data }};
          }}));
        }})()
        """
        res = cdp.call(
            "Runtime.evaluate",
            {"expression": expr, "awaitPromise": True, "returnByValue": True},
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"In-page GitLab API fetch failed: {res['exceptionDetails']}")
        items = (res.get("result") or {}).get("value") or []
        out: List[Tuple[int, Any]] = []
        for item in items:
            st = int(item.get("status") or 0)
            if st == 401:
                raise self._build_auth_error()
            out.append((st, item.get("data")))
        return out

    def _build_auth_error(self) -> GitLabAuthRequiredError:
        script_path = Path(__file__).resolve().parent / "cr.py"
        return GitLabAuthRequiredError(
            f"AUTH_REQUIRED: Not signed in to {self.mr.origin}. "
            f"Run `python3 {script_path} gitlab-sync-chrome` (if logged in on Chrome) "
            f"or `python3 {script_path} gitlab-login --url {self.mr.origin}`."
        )

    # -----------------------------------------------------------------------
    # High-Level MR Operations
    # -----------------------------------------------------------------------

    def inspect_mr(self) -> Dict[str, Any]:
        # Single batched call (1 WebSocket roundtrip over CDP!)
        (st_mr, mr_data), (st_notes, notes_data), (st_app, app_data) = self.request_api_batch(
            [
                ("GET", self._api_path(), None),
                ("GET", self._api_path("/notes?sort=asc&per_page=100"), None),
                ("GET", self._api_path("/approvals"), None),
            ]
        )

        if st_mr >= 400 or not isinstance(mr_data, dict):
            raise RuntimeError(mask_secrets(f"GitLab GET MR !{self.mr.iid} failed (HTTP {st_mr}): {mr_data}"))

        notes_list = notes_data if (st_notes < 400 and isinstance(notes_data, list)) else []
        approvals = app_data if (st_app < 400 and isinstance(app_data, dict)) else {}

        human_notes = []
        last_reviewed_sha: Optional[str] = None
        sha_in_note_re = re.compile(r"`([0-9a-f]{7,40})`")

        for n in notes_list:
            if n.get("system"):
                continue
            body = n.get("body") or ""
            author_obj = n.get("author") or {}
            human_notes.append(
                {
                    "id": n.get("id"),
                    "author": author_obj.get("username") or author_obj.get("name") or "",
                    "created_at": n.get("created_at"),
                    "note_url": f"{self.mr.web_url}#note_{n.get('id')}",
                    "body_preview": body[:300],
                    "body": body,
                }
            )
            if any(k in body.lower() for k in ("verdict:", "must fix", "must-fix", "request changes", "round ")):
                m_sha = sha_in_note_re.search(body)
                if m_sha:
                    last_reviewed_sha = m_sha.group(1)

        approved_by = [
            (u.get("user") or {}).get("username") or (u.get("user") or {}).get("name")
            for u in (approvals.get("approved_by") or [])
            if isinstance(u, dict)
        ]

        return {
            "provider": "gitlab",
            "iid": mr_data.get("iid") or self.mr.iid,
            "web_url": mr_data.get("web_url") or self.mr.web_url,
            "title": mr_data.get("title") or "",
            "description": mr_data.get("description") or "",
            "state": mr_data.get("state") or "",
            "author": (mr_data.get("author") or {}).get("username") or "",
            "author_name": (mr_data.get("author") or {}).get("name") or "",
            "source_branch": mr_data.get("source_branch") or "",
            "target_branch": mr_data.get("target_branch") or "",
            "head_sha": mr_data.get("sha") or "",
            "merge_commit_sha": mr_data.get("merge_commit_sha"),
            "has_conflicts": bool(mr_data.get("has_conflicts")),
            "merge_status": mr_data.get("merge_status") or "",
            "detailed_merge_status": mr_data.get("detailed_merge_status") or "",
            "force_remove_source_branch": bool(mr_data.get("force_remove_source_branch")),
            "approved": bool(approvals.get("approved") or approved_by),
            "approved_by": approved_by,
            "last_reviewed_sha": last_reviewed_sha,
            "human_notes_count": len(human_notes),
            "human_notes": [
                {k: v for k, v in hn.items() if k != "body"} for hn in human_notes[-15:]
            ],
            "_raw_human_notes": human_notes,
        }

    def post_comment_text(self, body: str, existing_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        clean_body = validate_markdown_text(body, source_label="inline comment")
        info = existing_info if existing_info is not None else self.inspect_mr()
        norm_target = _normalize_ws(clean_body)

        for hn in info.get("_raw_human_notes") or []:
            if _normalize_ws(hn.get("body") or "") == norm_target:
                return {
                    "posted": False,
                    "deduplicated": True,
                    "note_id": hn["id"],
                    "note_url": hn["note_url"],
                    "mr_url": self.mr.web_url,
                }

        st, resp = self.request_api("POST", self._api_path("/notes"), {"body": clean_body})
        if st >= 400 or not isinstance(resp, dict) or not resp.get("id"):
            raise RuntimeError(mask_secrets(f"GitLab POST comment failed on MR !{self.mr.iid} (HTTP {st}): {resp}"))

        note_id = resp["id"]
        return {
            "posted": True,
            "deduplicated": False,
            "note_id": note_id,
            "note_url": f"{self.mr.web_url}#note_{note_id}",
            "mr_url": self.mr.web_url,
        }

    def post_comment_from_file(self, file_path: Path, existing_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body = validate_markdown_draft_file(file_path)
        return self.post_comment_text(body, existing_info=existing_info)

    def approve_and_merge(
        self,
        approved_comment_file: Optional[Path] = None,
        comment_text: Optional[str] = None,
        lgtm: bool = False,
        expect_sha: Optional[str] = None,
        delete_source_branch: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute strict SHA-locked GitLab merge sequence in ONE persistent session:
        1. Inspect MR & verify `state == 'opened'`, zero conflicts, and `expect_sha` lock
        2. EXPLICIT UNCHECK: If `not delete_source_branch` and MR has `force_remove_source_branch=True`,
           explicitly call `PUT /merge_requests/:iid` with `{"remove_source_branch": False}` BEFORE merging
        3. Optional comment: Post `approved_comment_file`, `comment_text`, or short `--lgtm` note (or skip if none)
        4. Approve MR at exact `head_sha`
        5. Merge MR with `should_remove_source_branch=bool(delete_source_branch)`
        6. Post-merge verification: confirm `Merged` state and verify source branch still exists on remote
        """
        resolved_comment: Optional[str] = None
        if approved_comment_file is not None:
            resolved_comment = validate_markdown_draft_file(approved_comment_file)
        elif comment_text:
            resolved_comment = validate_markdown_text(comment_text, source_label="--comment-text")

        with self.session():
            info = self.inspect_mr()
            state = info["state"]
            live_sha = info["head_sha"]

            if state == "merged":
                return {
                    "already_merged": True,
                    "state": "merged",
                    "merge_commit_sha": info.get("merge_commit_sha"),
                    "mr_url": self.mr.web_url,
                    "source_branch": info["source_branch"],
                    "target_branch": info["target_branch"],
                    "source_branch_preserved": not bool(delete_source_branch),
                }
            if state != "opened":
                raise GitLabSafetyLockError(f"MR !{self.mr.iid} is in state '{state}', expected 'opened'.")
            if info["has_conflicts"]:
                raise GitLabSafetyLockError(f"MR !{self.mr.iid} has merge conflicts with '{info['target_branch']}'.")

            if expect_sha:
                exp = expect_sha.strip().lower()
                if not live_sha.lower().startswith(exp):
                    raise GitLabSafetyLockError(
                        f"SHA_MISMATCH on MR !{self.mr.iid}: reviewed '{expect_sha}', "
                        f"but remote HEAD is now '{live_sha[:8]}'. Re-run `cr.py verify` before merging."
                    )

            # Step 2: Explicit pre-merge uncheck if "Delete source branch" checkbox was ticked on MR
            source_branch_flag_unchecked = False
            if not delete_source_branch and info.get("force_remove_source_branch"):
                st_uncheck, uncheck_resp = self.request_api(
                    "PUT",
                    self._api_path(),
                    {"remove_source_branch": False},
                )
                if st_uncheck >= 400:
                    raise GitLabSafetyLockError(
                        mask_secrets(f"Failed to uncheck 'Delete source branch' on MR !{self.mr.iid} (HTTP {st_uncheck}): {uncheck_resp}")
                    )
                source_branch_flag_unchecked = True

            # Step 3: Optional comment (File / Inline / LGTM / Skipped)
            if resolved_comment is None and lgtm:
                resolved_comment = (
                    f"LGTM — verified `{live_sha[:7]}` (clean merge & quality checks PASS). "
                    f"Approving and merging into `{info['target_branch']}`."
                )

            comment_res: Optional[Dict[str, Any]] = None
            if resolved_comment is not None:
                comment_res = self.post_comment_text(resolved_comment, existing_info=info)

            # Step 4: Approve MR (tolerate 404/405 on GitLab Free/CE where approvals endpoint is unavailable)
            st_app, app_resp = self.request_api("POST", self._api_path("/approve"), {"sha": live_sha})
            approved_ok = st_app < 300 or info.get("approved", False)
            if not approved_ok:
                if "already approved" in json.dumps(app_resp).lower():
                    approved_ok = True
                elif st_app == 409:
                    raise GitLabSafetyLockError(
                        mask_secrets(f"GitLab POST /approve SHA conflict on MR !{self.mr.iid} (HTTP {st_app}): {app_resp}")
                    )
                elif st_app not in (404, 405):
                    raise RuntimeError(
                        mask_secrets(f"GitLab POST /approve failed on MR !{self.mr.iid} (HTTP {st_app}): {app_resp}")
                    )

            # Step 5: Merge MR with explicit `should_remove_source_branch`
            merge_payload = {
                "sha": live_sha,
                "should_remove_source_branch": bool(delete_source_branch),
            }
            st_m, m_resp = self.request_api("PUT", self._api_path("/merge"), merge_payload)
            if st_m >= 400:
                raise RuntimeError(
                    mask_secrets(f"GitLab PUT /merge failed on MR !{self.mr.iid} (HTTP {st_m}): {m_resp}")
                )

            # Step 6: Confirm final state + verify source branch still exists
            final_state = (m_resp.get("state") if isinstance(m_resp, dict) else "") or ""
            merge_commit_sha = (m_resp.get("merge_commit_sha") if isinstance(m_resp, dict) else None)
            deadline = time.time() + 12.0
            while final_state != "merged" and time.time() < deadline:
                time.sleep(0.8)
                st_chk, chk_data = self.request_api("GET", self._api_path())
                if st_chk < 400 and isinstance(chk_data, dict):
                    final_state = chk_data.get("state") or final_state
                    merge_commit_sha = chk_data.get("merge_commit_sha") or merge_commit_sha
                    if chk_data.get("merge_when_pipeline_succeeds") and final_state != "merged":
                        final_state = "merge_when_pipeline_succeeds"
                        break

            source_branch_still_exists: Optional[bool] = None
            if not delete_source_branch and info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                st_br, _ = self.request_api("GET", self._project_api_path(f"/repository/branches/{enc_br}"))
                source_branch_still_exists = (st_br == 200)

            return {
                "mr_url": self.mr.web_url,
                "iid": self.mr.iid,
                "source_branch": info["source_branch"],
                "target_branch": info["target_branch"],
                "reviewed_head_sha": live_sha,
                "state": final_state,
                "merge_commit_sha": merge_commit_sha,
                "approved": approved_ok,
                "source_branch_flag_unchecked": source_branch_flag_unchecked,
                "source_branch_preserved": not bool(delete_source_branch),
                "source_branch_still_exists": source_branch_still_exists,
                "comment": comment_res,
            }

    def verify_merge(self, expect_sha: str, require_source_branch: bool = True) -> Dict[str, Any]:
        """
        Post-merge verification for delegated/dev-executed merges:
        confirm MR is `merged`, merged commit/parent chain matches `expect_sha`,
        and source branch is still preserved on remote.
        """
        with self.session():
            info = self.inspect_mr()
            errors: List[str] = []
            if info["state"] != "merged":
                errors.append(f"MR !{self.mr.iid} state is '{info['state']}', expected 'merged'.")

            exp = (expect_sha or "").strip().lower()
            mr_head_sha = (info.get("head_sha") or "").strip()
            merge_commit_sha = (info.get("merge_commit_sha") or "").strip()
            parent_ids: List[str] = []

            if merge_commit_sha:
                st_c, c_data = self.request_api(
                    "GET",
                    self._project_api_path(f"/repository/commits/{merge_commit_sha}"),
                )
                if st_c < 400 and isinstance(c_data, dict):
                    parent_ids = [str(x) for x in (c_data.get("parent_ids") or [])]

            if not exp:
                sha_verified = False
                errors.append("Missing --expect-sha.")
            elif merge_commit_sha and parent_ids:
                in_parents = merge_commit_sha.lower().startswith(exp) or any(
                    p.lower().startswith(exp) for p in parent_ids
                )
                head_ok = (not mr_head_sha) or mr_head_sha.lower().startswith(exp)
                sha_verified = in_parents and head_ok
            elif merge_commit_sha:
                sha_verified = merge_commit_sha.lower().startswith(exp) or mr_head_sha.lower().startswith(exp)
            else:
                sha_verified = mr_head_sha.lower().startswith(exp)

            if exp and not sha_verified:
                errors.append(
                    f"SHA verification failed: expected '{expect_sha}', got MR head '{mr_head_sha[:12]}', "
                    f"merge commit '{merge_commit_sha[:12]}' (parents={', '.join(p[:12] for p in parent_ids) or 'none'})."
                )

            source_branch_still_exists: Optional[bool] = None
            if require_source_branch and info.get("source_branch"):
                enc_br = urllib.parse.quote(info["source_branch"], safe="")
                st_br, _ = self.request_api("GET", self._project_api_path(f"/repository/branches/{enc_br}"))
                source_branch_still_exists = (st_br == 200)
                if not source_branch_still_exists:
                    errors.append(
                        f"Source branch '{info['source_branch']}' was deleted or not found on remote."
                    )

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


class _RetryAfterSyncSignal(Exception):
    pass


def validate_markdown_text(text: str, source_label: str = "comment") -> str:
    clean = (text or "").strip()
    if not clean:
        raise ValueError(f"Empty {source_label}")
    m_ph = UNREPLACED_PLACEHOLDER_RE.search(clean)
    if m_ph:
        raise ValueError(
            f"{source_label} contains unreplaced template placeholder '{m_ph.group(0)}'"
        )
    return clean


def validate_markdown_draft_file(file_path: Path) -> str:
    p = Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Draft comment file does not exist: {p}")
    return validate_markdown_text(p.read_text(encoding="utf-8"), source_label=str(p))


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def build_gitlab_client(mr_url: str) -> GitLabClient:
    parsed = parse_pr_url(mr_url)
    if not parsed or parsed.provider != "gitlab":
        raise ValueError(f"Expected a valid GitLab MR URL, got: {mr_url!r}")
    return GitLabClient(parsed)
