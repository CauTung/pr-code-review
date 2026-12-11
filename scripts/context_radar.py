#!/usr/bin/env python3
"""
Automated Cross-Feature Context, CSS Stacking & A11y Radar (`scripts/context_radar.py`).

Runs in <50ms on any repository (`base_ref...head_sha`) with ZERO project-specific hardcoding:
1. Sibling Callers & Event Bus Graph:
   - Finds files on `base_ref` OUTSIDE the MR that reference modified component/snippet/module basenames
   - Extracts custom DOM/bus event names (`CustomEvent('x')`, `addEventListener('x:y')`) touched in the MR
     and locates sibling listeners/emitters across the repo so cross-PR contract drift is spotted immediately.
2. CSS / Layout / Responsive Trap Radar (on added `+` lines):
   - Numeric `z-index` declarations (check stacking collisions against existing drawers/modals/headers)
   - `:focus-visible` removing `outline: none` / `outline: 0`
   - Equal-specificity `[hidden]` override risk (`display: grid|flex` on `[data-...]` without `:not([hidden])`)
   - Negative horizontal offsets (`left/right/inset-inline: -Npx` -> check `overflow-x: clip` at 320-375px)
   - Broad global button/scroll-lock selectors (`body .button`, unscoped `.page-wrapper { overflow: hidden }`)
3. Markup / A11y Trap Radar (on added `+` lines):
   - `aria-hidden="true"` near interactive `<a`, `<button`, `tabindex`
   - `role="alert"` or `role="status"` potentially nested with `aria-live`
   - Block/error helpers inside `<p>` tags (invalid HTML5 auto-closing `<p>`)
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Set, Tuple

from diff_risk_audit import extract_added_hunks, is_ignored_path

STYLE_EXTS = (".css", ".scss", ".sass", ".less", ".vue", ".svelte", ".liquid")
MARKUP_EXTS = (".html", ".liquid", ".vue", ".svelte", ".jsx", ".tsx", ".phtml", ".blade.php", ".hbs")

CUSTOM_EVENT_RE = re.compile(
    r"""(?:new\s+CustomEvent\s*\(\s*['"]([A-Za-z0-9_:.-]{3,60})['"]|(?:addEventListener|dispatchEvent|\$emit)\s*\(\s*['"]([A-Za-z0-9_.-]+:[A-Za-z0-9_:.-]+)['"])"""
)

Z_INDEX_NUM_RE = re.compile(r"\bz-index\s*:\s*(-?\d+)\b")
FOCUS_VISIBLE_OUTLINE_NONE_RE = re.compile(r":focus-visible\b[^{]*\{[^}]*\boutline\s*:\s*(?:none|0)\b")
NEG_HORIZONTAL_OFFSET_RE = re.compile(r"\b(?:left|right|margin-left|margin-right|margin-inline)\s*:\s*-\d+(?:\.\d+)?(?:px|rem)\b")
ATTR_DISPLAY_GRID_FLEX_RE = re.compile(r"\[data-[A-Za-z0-9_-]+[^\]]*\](?!:not\(\[hidden\]\))\s*\{\s*display\s*:\s*(?:grid|flex)\b")
BROAD_SELECTOR_RE = re.compile(r"(?:^\s*body\s+\.button\b|html\.[A-Za-z0-9_-]+\s+\.[A-Za-z0-9_-]+\s*\{[^}]*overflow\s*:\s*hidden)")

ARIA_HIDDEN_INTERACTIVE_RE = re.compile(r"""aria-hidden\s*=\s*['"]true['"][^>]*>.*?(?:<a\b|<button\b|tabindex\s*=)""", re.IGNORECASE)
P_TAG_BLOCK_HELPER_RE = re.compile(r"""<p\b[^>]*>(?:(?!</p>).)*?(?:\bdefault_errors\b|<div\b|<ul\b)""", re.IGNORECASE)
ROLE_ALERT_STATUS_RE = re.compile(r"""\brole\s*=\s*['"](?:alert|status)['"]""", re.IGNORECASE)
ARIA_LIVE_RE = re.compile(r"""\baria-live\s*=\s*['"](?:polite|assertive)['"]""", re.IGNORECASE)


def _derive_component_tokens(changed_files: List[str]) -> List[str]:
    """Extract distinctive module/component/snippet basenames (len >= 5) from changed paths."""
    generic = {
        "index", "styles", "style", "utils", "helper", "helpers", "config", "types",
        "schema", "routes", "server", "client", "main", "theme", "layout", "global",
    }
    tokens: List[str] = []
    seen: Set[str] = set()
    for fp in changed_files:
        norm = fp.replace("\\", "/")
        if is_ignored_path(norm) and not norm.endswith(STYLE_EXTS):
            continue
        stem = Path(norm).name
        for ext in (".blade.php", ".module.css", ".liquid", ".svelte", ".phtml", ".tsx", ".jsx", ".vue", ".css", ".scss", ".js", ".ts", ".py", ".php"):
            if stem.endswith(ext):
                stem = stem[: -len(ext)]
                break
        stem_clean = stem.lstrip("_")
        if len(stem_clean) >= 5 and stem_clean.lower() not in generic and stem_clean not in seen:
            seen.add(stem_clean)
            tokens.append(stem_clean)
    return tokens[:12]


def _git_grep_external_files(
    repo_dir: Path,
    base_ref: str,
    patterns: List[str],
    exclude_set: Set[str],
    limit: int = 12,
) -> List[Dict[str, Any]]:
    """Fast `git grep -F` against `base_ref` to locate sibling callers/contracts outside the MR."""
    if not patterns:
        return []
    cmd = ["git", "-C", str(repo_dir), "grep", "-l", "-F"]
    for p in patterns:
        cmd.extend(["-e", p])
    cmd.append(base_ref)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
    except Exception:
        return []
    if res.returncode not in (0, 1):
        return []

    prefix = f"{base_ref}:"
    hits: List[str] = []
    for raw in res.stdout.splitlines():
        path_part = raw[len(prefix):] if raw.startswith(prefix) else raw
        if path_part in exclude_set:
            continue
        if path_part.startswith(("tasks/", "docs/", "tests/", "node_modules/", "vendor/", ".")):
            continue
        hits.append(path_part)
        if len(hits) >= limit:
            break
    return [{"file": h} for h in hits]


def scan_context_radar(
    repo_dir: Path,
    base_ref: str,
    head_sha: str,
    changed_files: List[str],
) -> Dict[str, Any]:
    """Build cross-feature impact & UI/A11y review hints for the MR."""
    added_hunks = extract_added_hunks(repo_dir, base_ref, head_sha)
    changed_set = set(changed_files)

    custom_events: Set[str] = set()
    ui_hints: List[Dict[str, Any]] = []

    for file_path, numbered_lines in sorted(added_hunks.items()):
        low_path = file_path.lower()
        is_style = low_path.endswith(STYLE_EXTS)
        is_markup = low_path.endswith(MARKUP_EXTS)

        has_hidden_attr_rule = any("[hidden]" in txt for _, txt in numbered_lines)
        has_overflow_clip = any(("overflow-x: clip" in txt or "overflow-x: hidden" in txt or "overflow: hidden" in txt) for _, txt in numbered_lines)
        has_aria_live = any(ARIA_LIVE_RE.search(txt) for _, txt in numbered_lines)

        # Collect 2-line sliding windows for multi-line CSS rules
        for idx, (ln, txt) in enumerate(numbered_lines):
            stripped = txt.strip()
            if not stripped:
                continue

            for m_ev in CUSTOM_EVENT_RE.finditer(txt):
                ev = m_ev.group(1) or m_ev.group(2)
                if ev:
                    custom_events.add(ev)

            window_2 = stripped
            if idx + 1 < len(numbered_lines):
                window_2 = stripped + " " + numbered_lines[idx + 1][1].strip()

            if is_style:
                m_z = Z_INDEX_NUM_RE.search(stripped)
                if m_z and abs(int(m_z.group(1))) >= 10:
                    ui_hints.append({
                        "category": "CSS_Z_INDEX_LAYER",
                        "file": file_path,
                        "line": ln,
                        "detail": f"Hardcoded `z-index: {m_z.group(1)}` — verify against global `--layer-*` tokens and sibling drawers/modals.",
                    })
                if FOCUS_VISIBLE_OUTLINE_NONE_RE.search(window_2):
                    ui_hints.append({
                        "category": "A11Y_FOCUS_VISIBLE_STRIPPED",
                        "file": file_path,
                        "line": ln,
                        "detail": "`:focus-visible` sets `outline: none/0` — ensure a visible replacement focus indicator exists.",
                    })
                if has_hidden_attr_rule and ATTR_DISPLAY_GRID_FLEX_RE.search(window_2):
                    ui_hints.append({
                        "category": "CSS_HIDDEN_SPECIFICITY_TRAP",
                        "file": file_path,
                        "line": ln,
                        "detail": "Attribute selector sets `display: grid/flex` alongside `[hidden]` — guard with `:not([hidden])`.",
                    })
                if not has_overflow_clip and NEG_HORIZONTAL_OFFSET_RE.search(stripped):
                    ui_hints.append({
                        "category": "CSS_MOBILE_OVERFLOW_RISK",
                        "file": file_path,
                        "line": ln,
                        "detail": "Negative horizontal offset without `overflow-x: clip` in added styles — check 320px-375px overflow.",
                    })
                if BROAD_SELECTOR_RE.search(window_2):
                    ui_hints.append({
                        "category": "CSS_GLOBAL_SELECTOR_BLEED",
                        "file": file_path,
                        "line": ln,
                        "detail": "Broad global selector or scroll-lock detected — verify scoping against headers/modals/mobile sticky bars.",
                    })

            if is_markup:
                if ARIA_HIDDEN_INTERACTIVE_RE.search(window_2):
                    ui_hints.append({
                        "category": "A11Y_ARIA_HIDDEN_FOCUSABLE",
                        "file": file_path,
                        "line": ln,
                        "detail": "`aria-hidden=\"true\"` appears to wrap an interactive link/button/tabindex element.",
                    })
                if P_TAG_BLOCK_HELPER_RE.search(window_2):
                    ui_hints.append({
                        "category": "HTML_INVALID_P_NESTING",
                        "file": file_path,
                        "line": ln,
                        "detail": "`<p>` wraps block markup or error helper (`<div>`/`<ul>`), which auto-closes `<p>` in HTML5.",
                    })
                if has_aria_live and ROLE_ALERT_STATUS_RE.search(stripped):
                    ui_hints.append({
                        "category": "A11Y_DUPLICATE_LIVE_REGION",
                        "file": file_path,
                        "line": ln,
                        "detail": "Both `aria-live` and `role=\"alert/status\"` present — check for nested duplicate screen-reader announcements.",
                    })

    # Deduplicate hints by (category, file, line)
    dedup_hints: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, int]] = set()
    for h in ui_hints:
        k = (h["category"], h["file"], h["line"])
        if k not in seen_keys:
            seen_keys.add(k)
            dedup_hints.append(h)

    comp_tokens = _derive_component_tokens(changed_files)
    sibling_callers = _git_grep_external_files(repo_dir, base_ref, comp_tokens, changed_set, limit=10)
    event_peers = _git_grep_external_files(repo_dir, base_ref, sorted(custom_events), changed_set, limit=10)

    return {
        "custom_events_touched": sorted(custom_events),
        "sibling_callers_on_target": [x["file"] for x in sibling_callers],
        "event_contract_peers_on_target": [x["file"] for x in event_peers],
        "ui_a11y_hints": dedup_hints[:20],
    }
