#!/usr/bin/env python3
"""
Canonical Review Findings Engine (`scripts/findings.py`).

One canonical findings file per review round is the Single Source of Truth; GitLab / ClickUp
drafts are rendered from it and validated against it.

Canonical file: `<task_dir>/evidence/changelog/mr<IID>_r<N>.findings.md`

```markdown
# Findings — MR !<IID> Round <N>
Verdict: REQUEST CHANGES | APPROVED | APPROVED WITH FOLLOW-UPS | BLOCKED
SHA: <short_sha>
Language: <vi|en|...>
Runtime: VERIFIED (<receipts>) | NOT VERIFIED (<checks handed to QA/dev>) | N/A
Must Fix justification: <optional, required when Must Fix count exceeds the soft cap>

## Verification
- Ran & passed: <gate>, <gate>
- Ran & failed: <gate> (attributed: PR | baseline | env)
- Not run: <gate> (reason) [waived by <who>]

## F1 [Must Fix] [dev-bug] [escaping-injection] <Title — impact>
- Location: `path/to/file:line`
- Scenario: <concrete failure scenario>
- Fix: <fix direction + existing helper/pattern>
- Status: open | resolved | regressed | waived (<reason, by whom>) | deferred (<ticket/link>, <owner>)
```

Stdlib only (Python 3.10+).
"""

from __future__ import annotations

from datetime import datetime, timedelta
import fnmatch
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

RESOURCES_DIR = Path(__file__).resolve().parent.parent / "resources"
TEMPLATES_DIR = RESOURCES_DIR / "templates"
ADVERSARIAL_PROBES_FILE = RESOURCES_DIR / "data" / "adversarial_probes.json"

SEVERITIES = ("Must Fix", "Should Fix", "Nice-to-fix", "Spec Gap")
TAGS = ("dev-bug", "spec-gap", "guardrail-gap")
VERDICTS = ("REQUEST CHANGES", "APPROVED WITH FOLLOW-UPS", "APPROVED", "BLOCKED")
STATUSES = ("open", "resolved", "regressed", "waived", "deferred")
RISK_TIERS = ("LOW", "MEDIUM", "CRITICAL")
CATEGORIES = (
    "escaping-injection",
    "authz-secrets",
    "lifecycle-cleanup",
    "a11y",
    "seo-geo",
    "hardcoded-placeholder",
    "generated-artifact",
    "scope-mixing",
    "concurrency-transaction",
    "timezone-locale",
    "data-contract",
    "performance",
    "error-handling",
    "test-adequacy",
    "other",
)

FINDING_HEADER_RE = re.compile(
    r"^##\s+(F\d+)\s+\[([^\]]+)\]\s+\[([^\]]+)\](?:\s+\[([^\]]+)\])?\s+(.+?)\s*$"
)
META_RE = re.compile(
    r"^(Verdict|SHA|Language|Runtime|Risk Tier|Security Probes|Must Fix justification)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
FIELD_RE = re.compile(r"^-\s+(Location|Scenario|Fix|Status)\s*:\s*(.+?)\s*$", re.IGNORECASE)
VERIF_RE = re.compile(r"^-\s+(Ran\s*&\s*passed|Ran\s*&\s*failed|Not\s+run)\s*:\s*(.*?)\s*$", re.IGNORECASE)
FINDING_ID_RE = re.compile(r"\bF(\d+)\b")
ROUND_FILE_RE = re.compile(r"^mr(\d+)_r(\d+)\.findings\.md$")

SECRET_MASK_RES: List[re.Pattern] = [
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"shp(?:at|ca|pa|ss)_[A-Za-z0-9]{32,}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s/@\"']+:)([^@\s/\"']{6,})(?=@)"),
    re.compile(
        r"""(?i)((?:access|refresh|api|auth|client|hash|encryption|signing|session|smtp|jwt|webhook|aws|private)?[_-]?(?:token|secret|password|passwd|api[_-]?key|encryption[_-]?key)["']?\s*[:=]\s*["']?)([A-Za-z0-9._\-/+=]{12,})"""
    ),
]


# ---------------------------------------------------------------------------
# Secret masking (reviewer-side hygiene)
# ---------------------------------------------------------------------------

def mask_secrets(text: str) -> str:
    """Mask token-like values before printing or persisting probe receipts."""
    if not text:
        return text
    out = text
    for pat in SECRET_MASK_RES:
        if pat.groups >= 2:
            out = pat.sub(lambda m: m.group(1) + _mask_value(m.group(2)), out)
        else:
            out = pat.sub(lambda m: _mask_value(m.group(0)), out)
    return out


def _mask_value(val: str) -> str:
    if len(val) <= 8:
        return "***"
    return f"{val[:4]}***{val[-2:]}"


def mask_obj(obj: Any) -> Any:
    """Recursively mask secrets inside JSON-serializable structures."""
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, list):
        return [mask_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: mask_obj(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _norm_severity(raw: str) -> str:
    low = raw.strip().lower().replace("_", " ")
    for s in SEVERITIES:
        if low == s.lower() or low.replace("-", " ") == s.lower().replace("-", " "):
            return s
    return raw.strip()


def _norm_verdict(raw: str) -> str:
    up = re.sub(r"\s+", " ", raw.strip().upper()).replace("—", "-")
    for v in VERDICTS:
        if up.startswith(v):
            return v
    return up


def _status_kind(raw: str) -> str:
    low = (raw or "").strip().lower()
    for s in STATUSES:
        if low.startswith(s):
            return s
    return low or "open"


def parse_findings(text: str) -> Dict[str, Any]:
    meta: Dict[str, str] = {}
    findings: List[Dict[str, Any]] = []
    verification: Dict[str, List[str]] = {"passed": [], "failed": [], "not_run": []}
    has_verification = False
    cur: Optional[Dict[str, Any]] = None
    section = ""

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        m_h = FINDING_HEADER_RE.match(line)
        if m_h:
            cur = {
                "id": m_h.group(1),
                "severity": _norm_severity(m_h.group(2)),
                "tag": m_h.group(3).strip().lower(),
                "category": (m_h.group(4) or "").strip().lower(),
                "title": m_h.group(5).strip(),
                "location": "",
                "scenario": "",
                "fix": "",
                "status_raw": "open",
                "status": "open",
            }
            findings.append(cur)
            section = "finding"
            continue
        if line.startswith("## "):
            cur = None
            section = "verification" if line[3:].strip().lower().startswith("verification") else "other"
            if section == "verification":
                has_verification = True
            continue
        if section == "finding" and cur is not None:
            m_f = FIELD_RE.match(line.strip())
            if m_f:
                key = m_f.group(1).lower()
                if key == "status":
                    cur["status_raw"] = m_f.group(2)
                    cur["status"] = _status_kind(m_f.group(2))
                else:
                    cur[key] = m_f.group(2)
            continue
        if section == "verification":
            m_v = VERIF_RE.match(line.strip())
            if m_v:
                bucket = m_v.group(1).lower().replace(" ", "")
                key = "passed" if "passed" in bucket else ("failed" if "failed" in bucket else "not_run")
                items = [i.strip() for i in _split_items(m_v.group(2)) if i.strip() and i.strip().lower() != "none"]
                verification[key].extend(items)
            continue
        m_m = META_RE.match(line.strip())
        if m_m and not findings:
            meta[m_m.group(1).lower()] = m_m.group(2)

    return {
        "verdict": _norm_verdict(meta.get("verdict", "")),
        "sha": meta.get("sha", ""),
        "language": meta.get("language", ""),
        "runtime": meta.get("runtime", ""),
        "risk_tier": meta.get("risk tier", "").strip().upper(),
        "security_probes": meta.get("security probes", "").strip(),
        "must_fix_justification": meta.get("must fix justification", ""),
        "findings": findings,
        "verification": verification,
        "has_verification": has_verification,
    }


def _split_items(raw: str) -> List[str]:
    """Split on commas/semicolons that are NOT inside parentheses."""
    items: List[str] = []
    depth = 0
    buf = ""
    for ch in raw:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch in ",;" and depth == 0:
            items.append(buf)
            buf = ""
        else:
            buf += ch
    items.append(buf)
    return items


def load_findings(path: Path) -> Dict[str, Any]:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Findings file does not exist: {p}")
    doc = parse_findings(p.read_text(encoding="utf-8"))
    doc["path"] = str(p)
    m = ROUND_FILE_RE.match(p.name)
    doc["iid"] = int(m.group(1)) if m else None
    doc["round"] = int(m.group(2)) if m else None
    return doc


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _gate_key(item: str) -> str:
    return re.sub(r"\s*\(.*$", "", item).strip().strip("`").lower()


def validate_findings(
    doc: Dict[str, Any],
    prev_doc: Optional[Dict[str, Any]] = None,
    must_fix_soft_cap: int = 5,
    require_critical_security: bool = False,
) -> Tuple[List[str], List[str]]:
    """Return (errors, warnings) for a canonical findings document (optionally vs previous round)."""
    errors: List[str] = []
    warnings: List[str] = []
    verdict = doc.get("verdict") or ""
    findings = doc.get("findings") or []

    if verdict not in VERDICTS:
        errors.append(f"Missing/invalid `Verdict:` (expected one of {', '.join(VERDICTS)}).")
    if not doc.get("sha"):
        errors.append("Missing `SHA:` line (reviewed commit).")
    if not doc.get("runtime"):
        errors.append("Missing `Runtime:` line (VERIFIED (...) | NOT VERIFIED (...) | N/A).")
    if not doc.get("has_verification"):
        errors.append("Missing `## Verification` block (Ran & passed / Ran & failed / Not run).")
    risk_tier = (doc.get("risk_tier") or "").strip().upper()
    if risk_tier and risk_tier not in RISK_TIERS:
        errors.append(f"Invalid `Risk Tier:` `{risk_tier}` (expected one of {', '.join(RISK_TIERS)}).")
    if require_critical_security and risk_tier != "CRITICAL":
        errors.append("CRITICAL security surface detected; findings must declare `Risk Tier: CRITICAL`.")

    seen_ids = set()
    must_fix_open = 0
    for f in findings:
        fid = f["id"]
        if fid in seen_ids:
            errors.append(f"Duplicate finding ID {fid}.")
        seen_ids.add(fid)
        if f["severity"] not in SEVERITIES:
            errors.append(f"{fid}: unknown severity `{f['severity']}`.")
        if f["tag"] not in TAGS:
            errors.append(f"{fid}: tag must be one of {', '.join(TAGS)} (got `{f['tag']}`).")
        if f.get("category") and f["category"] not in CATEGORIES:
            warnings.append(f"{fid}: category `{f['category']}` is not in the shared taxonomy.")
        if f["tag"] == "spec-gap" and f["severity"] in ("Must Fix", "Should Fix"):
            errors.append(f"{fid}: spec-gap findings must use severity [Spec Gap] (tracked out-of-band), not {f['severity']}.")
        if f["severity"] == "Spec Gap" and f["tag"] != "spec-gap":
            errors.append(f"{fid}: [Spec Gap] severity requires the `spec-gap` tag.")
        if f["severity"] == "Must Fix":
            for fld in ("location", "scenario", "fix"):
                if not f.get(fld):
                    errors.append(f"{fid}: Must Fix requires `- {fld.capitalize()}:`.")
            if f["status"] in ("open", "regressed"):
                must_fix_open += 1
        if f["status"] == "waived" and not re.search(r"\(.+\)", f.get("status_raw", "")):
            errors.append(f"{fid}: `waived` status needs `(reason, by whom)`.")
        if f["status"] == "deferred" and not re.search(r"\(.+\)", f.get("status_raw", "")):
            errors.append(f"{fid}: `deferred` status needs `(ticket/link, owner)`.")

    must_fix_total = sum(1 for f in findings if f["severity"] == "Must Fix" and f["status"] in ("open", "regressed"))
    if must_fix_total > must_fix_soft_cap and not doc.get("must_fix_justification"):
        warnings.append(
            f"{must_fix_total} open Must Fix items exceed the soft cap ({must_fix_soft_cap}); re-triage with the "
            "Merge-Blocking Test or add `Must Fix justification:`."
        )

    if verdict.startswith("APPROVED"):
        if must_fix_open:
            errors.append(f"APPROVED blocked: {must_fix_open} Must Fix item(s) not resolved.")
        open_should = [f["id"] for f in findings if f["severity"] == "Should Fix" and f["status"] in ("open", "regressed")]
        if open_should:
            errors.append(
                f"APPROVED blocked: Should Fix {', '.join(open_should)} still open — mark resolved, waived (reason) or deferred (link)."
            )
        deferred = [f["id"] for f in findings if f["status"] == "deferred"]
        if deferred and verdict != "APPROVED WITH FOLLOW-UPS":
            errors.append(f"Deferred items {', '.join(deferred)} require verdict `APPROVED WITH FOLLOW-UPS`.")
        failed_pr = [g for g in doc["verification"]["failed"] if "attributed: pr" in g.lower()]
        if failed_pr:
            errors.append(f"APPROVED blocked: gate(s) failing due to the PR: {', '.join(failed_pr)}.")
        if risk_tier == "CRITICAL" or require_critical_security:
            sec_probes = (doc.get("security_probes") or "").strip()
            sec_low = sec_probes.lower()
            is_missing_probe = (
                not sec_probes
                or sec_low in ("n/a", "none", "tbd", "pending")
                or sec_low.startswith("pending ")
            )
            if is_missing_probe:
                errors.append(
                    "APPROVED blocked for CRITICAL risk tier: record concrete adversarial checks in `Security Probes:` (or `waived (<reason, by whom>)`)."
                )
    if verdict == "REQUEST CHANGES" and not must_fix_open:
        warnings.append("Verdict is REQUEST CHANGES but no open Must Fix item exists (check severity calibration).")

    if prev_doc:
        cur_by_id = {f["id"]: f for f in findings}
        for pf in prev_doc.get("findings") or []:
            if pf["status"] in ("resolved", "waived", "deferred"):
                continue
            if pf["id"] not in cur_by_id:
                errors.append(f"Carry-forward: prior finding {pf['id']} ({pf['severity']}) missing from this round.")
            elif (
                cur_by_id[pf["id"]]["status"] == "open"
                and verdict.startswith("APPROVED")
                and (
                    cur_by_id[pf["id"]].get("severity") in ("Must Fix", "Should Fix")
                    or pf.get("severity") in ("Must Fix", "Should Fix")
                )
            ):
                errors.append(f"Carry-forward: prior finding {pf['id']} still `open`.")
        cur_ran = {_gate_key(g) for g in doc["verification"]["passed"] + doc["verification"]["failed"]}
        cur_not_run = {_gate_key(g): g for g in doc["verification"]["not_run"]}
        for g in prev_doc.get("verification", {}).get("not_run") or []:
            k = _gate_key(g)
            if k in cur_ran:
                continue
            if k not in cur_not_run:
                errors.append(f"Carry-forward: gate `{k}` was `Not run` last round and is missing now.")
            elif verdict.startswith("APPROVED") and "waived" not in cur_not_run[k].lower():
                errors.append(f"APPROVED blocked: gate `{k}` still `Not run` without an explicit waiver.")

    return errors, warnings


def first_content_line(text: str) -> str:
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s or s.startswith("@"):
            continue
        return s
    return ""


def has_verdict_first(text: str) -> bool:
    return bool(re.match(r"^(?:#+\s*)?(?:\*\*)?Verdict\s*:", first_content_line(text), re.IGNORECASE))


def check_channel_draft(doc: Dict[str, Any], draft_text: str, channel: str = "pr") -> List[str]:
    """Ensure a channel draft is a faithful rendering of the canonical findings file."""
    errors: List[str] = []
    if not has_verdict_first(draft_text):
        errors.append(f"{channel}: first content line must start with `Verdict:`.")
    else:
        line = first_content_line(draft_text)
        drawn = _norm_verdict(re.sub(r"^(?:#+\s*)?(?:\*\*)?Verdict\s*:\s*(?:\*\*)?", "", line, flags=re.IGNORECASE))
        if doc.get("verdict") and drawn != doc["verdict"]:
            errors.append(f"{channel}: verdict `{drawn}` differs from canonical `{doc['verdict']}`.")
    known = {f["id"] for f in doc.get("findings") or []}
    cited = {f"F{n}" for n in FINDING_ID_RE.findall(draft_text)}
    unknown = sorted(cited - known, key=lambda x: int(x[1:]))
    if unknown:
        errors.append(f"{channel}: cites finding ID(s) not in canonical file: {', '.join(unknown)}.")
    for f in doc.get("findings") or []:
        if f["severity"] == "Must Fix" and f["status"] in ("open", "regressed") and f["id"] not in cited:
            errors.append(f"{channel}: open Must Fix {f['id']} is missing from the draft.")
    if doc.get("verdict", "").startswith("APPROVED") and doc.get("runtime"):
        if channel in ("pr", "gitlab") and "runtime:" not in draft_text.lower():
            errors.append(f"{channel}: approval draft must repeat the `Runtime:` line.")
        if "not verified" in (doc.get("runtime") or "").lower():
            top_lines = [
                ln.strip().lower()
                for ln in (draft_text or "").splitlines()
                if ln.strip() and not ln.strip().startswith("@")
            ][:3]
            if not any("runtime:" in ln for ln in top_lines):
                errors.append(
                    f"{channel}: `Runtime: NOT VERIFIED` must appear near the top of the verdict (first 3 content lines), not buried at the bottom."
                )
    return errors


def clickup_length_warning(text: str, max_lines: int) -> Optional[str]:
    n = sum(1 for l in (text or "").splitlines() if l.strip())
    if max_lines and n > max_lines:
        return f"Tracker draft has {n} non-empty lines (budget {max_lines}); keep detail on the PR comment and link it."
    return None


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------

def summarize_counts(doc: Dict[str, Any]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in doc.get("findings") or []:
        if f["status"] in ("open", "regressed") and f["severity"] in counts:
            counts[f["severity"]] += 1
    return counts


def render_clickup_focus_lines(doc: Dict[str, Any], note_url: str = "") -> List[str]:
    """Short ClickUp summary: counts + open Must Fix titles + link to the full GitLab note."""
    c = summarize_counts(doc)
    lines = [
        f"Open findings: Must Fix {c['Must Fix']}, Should Fix {c['Should Fix']}, Nice-to-fix {c['Nice-to-fix']}"
        + (f", Spec Gap {c['Spec Gap']}" if c["Spec Gap"] else "")
        + "."
    ]
    for f in doc.get("findings") or []:
        if f["severity"] == "Must Fix" and f["status"] in ("open", "regressed"):
            loc = f" ({f['location']})" if f.get("location") else ""
            lines.append(f"**[{f['id']}] Must Fix**: {f['title']}{loc}")
    deferred = [f for f in doc.get("findings") or [] if f["status"] == "deferred"]
    for f in deferred:
        lines.append(f"[{f['id']}] Follow-up: {f['title']} — {f['status_raw']}")
    if doc.get("runtime"):
        lines.append(f"Runtime: {doc['runtime']}")
    if note_url:
        lines.append(f"Full review detail: {note_url}")
    return lines


def _format_gitlab_finding(f: Dict[str, Any]) -> List[str]:
    loc = f" (`{f['location']}`)" if f.get("location") else ""
    lines = [f"- **[{f['id']}] {f['title']}**{loc}"]
    if f.get("scenario"):
        lines.append(f"  - {f['scenario']}")
    if f.get("fix"):
        lines.append(f"  - **Fix**: {f['fix']}")
    return lines


def render_gitlab_markdown(doc: Dict[str, Any], target_branch: str = "", round_num: int = 1) -> str:
    """Render a Verdict-first GitLab review comment directly from canonical findings."""
    verdict = doc.get("verdict") or "REQUEST CHANGES"
    sha = doc.get("sha") or "HEAD"
    findings = doc.get("findings") or []

    if round_num > 1 and verdict in ("REQUEST CHANGES", "BLOCKED"):
        lines = [f"### Verdict: {verdict} (Round {round_num}, `{sha}`)"]
    else:
        lines = [f"### Verdict: {verdict}"]

    runtime_val = (doc.get("runtime") or "").strip()
    if runtime_val and (verdict.startswith("APPROVED") or runtime_val.upper() != "N/A"):
        lines.append(f"Runtime: {runtime_val}")
    lines.append("")

    if doc.get("has_verification"):
        lines.append(format_verification_block(doc["verification"]))
        lines.append("")

    if verdict in ("REQUEST CHANGES", "BLOCKED"):
        open_items = [f for f in findings if f["status"] in ("open", "regressed")]
        prior_resolved = [f for f in findings if round_num > 1 and f["status"] in ("resolved", "waived", "deferred")]
        if prior_resolved:
            lines.append("### Prior Findings Status")
            for f in prior_resolved:
                lines.append(f"- [{f['id']}] {f['title']} — `{f['status_raw']}`")
            lines.append("")

        sections = [
            ("### 1. Must Fix", [f for f in open_items if f["severity"] == "Must Fix"]),
            ("### 2. Should Fix", [f for f in open_items if f["severity"] == "Should Fix"]),
            ("### 3. Spec Gap / Follow-up *(recommend separate ticket/CR)*", [f for f in open_items if f["severity"] == "Spec Gap"]),
            ("### 4. Nice-to-fix *(non-blocking)*", [f for f in open_items if f["severity"] == "Nice-to-fix"]),
        ]
        for heading, items in sections:
            if not items:
                continue
            lines.append(heading)
            lines.append("")
            for item in items:
                lines.extend(_format_gitlab_finding(item))
            lines.append("")
    else:
        summary_lines = [
            f"- [{f['id']}] {f['title']} — `{f['status_raw']}`"
            for f in findings
            if f["status"] != "deferred" and not f["title"].startswith("Title — impact")
        ]
        if summary_lines:
            lines.append(f"Verified `{sha}`" + (f" (target `{target_branch}`)" if target_branch else "") + ":")
            lines.extend(summary_lines)
            lines.append("")
        deferred = [f for f in findings if f["status"] == "deferred"]
        if deferred:
            lines.append("### Deferred Follow-ups")
            for f in deferred:
                lines.append(f"- [{f['id']}] {f['title']} — {f['status_raw']}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_verification_block(receipt: Dict[str, Any]) -> Dict[str, List[str]]:
    """Build the 3-bucket Verification block from a `run_worktree_verification` receipt."""
    passed: List[str] = []
    failed: List[str] = []
    not_run: List[str] = []
    m = receipt.get("mergeability") or {}
    (passed if m.get("clean") else failed).append(
        "merge into target" + ("" if m.get("clean") else " (attributed: PR)")
    )
    h = receipt.get("hygiene") or {}
    (passed if h.get("passed") else failed).append("hygiene scan" + ("" if h.get("passed") else " (attributed: PR)"))
    drs = receipt.get("diff_risk_scan")
    if drs:
        (passed if drs.get("passed") else failed).append(
            "diff risk scan" + ("" if drs.get("passed") else " (attributed: PR)")
        )
    for q in receipt.get("quality_gates") or []:
        name = q.get("name") or q.get("command") or "gate"
        if q.get("passed"):
            passed.append(name + (" (legacy-only warn)" if q.get("legacy_only_warning") else ""))
        else:
            tail = (q.get("output_tail") or "").lower()
            env_like = any(
                k in tail
                for k in ("command not found", "cannot find module", "econnrefused", "no such file", "database", "env")
            )
            failed.append(f"{name} (attributed: {'env?' if env_like else 'PR?'} — confirm vs target baseline)")
    if receipt.get("ui_affecting"):
        not_run.append("runtime/visual check (reason: requires browser/preview — mark VERIFIED or hand to QA)")
    eg = receipt.get("execution_gate") or {}
    if eg.get("status") in ("PAUSED", "STATIC_ONLY"):
        not_run.append(f"build/lint/test gates (reason: execution gate {eg['status']} — {eg.get('reason') or 'skipped'})")
    if receipt.get("detected_risk_tier") == "CRITICAL" and receipt.get("security_surfaces"):
        surfs = ", ".join(str(s) for s in receipt["security_surfaces"])
        not_run.append(f"security adversarial probes (reason: CRITICAL surface(s): {surfs} — record results in Security Probes:)")
    return {"passed": passed, "failed": failed, "not_run": not_run}


def format_verification_block(block: Dict[str, List[str]]) -> str:
    return "\n".join(
        [
            "## Verification",
            f"- Ran & passed: {', '.join(block['passed']) or 'none'}",
            f"- Ran & failed: {', '.join(block['failed']) or 'none'}",
            f"- Not run: {', '.join(block['not_run']) or 'none'}",
        ]
    )


# ---------------------------------------------------------------------------
# UI detection, prior-round lookup, recurring categories
# ---------------------------------------------------------------------------

def detect_ui_files(paths: Iterable[str], patterns: Iterable[str]) -> List[str]:
    pats = [p for p in patterns if p]
    out: List[str] = []
    for p in paths:
        norm = p.replace("\\", "/")
        cand = "/" + norm
        if any(fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(cand, pat) for pat in pats):
            out.append(p)
    return out


def find_round_files(changelog_dir: Path, iid: int) -> List[Tuple[int, Path]]:
    d = Path(changelog_dir)
    if not d.is_dir():
        return []
    out: List[Tuple[int, Path]] = []
    for p in d.glob(f"mr{iid}_r*.findings.md"):
        m = ROUND_FILE_RE.match(p.name)
        if m and int(m.group(1)) == int(iid):
            out.append((int(m.group(2)), p))
    return sorted(out)


def latest_prior_findings(changelog_dir: Path, iid: int, before_round: Optional[int] = None) -> Optional[Path]:
    rounds = find_round_files(changelog_dir, iid)
    if before_round is not None:
        rounds = [r for r in rounds if r[0] < before_round]
    return rounds[-1][1] if rounds else None


def recurring_categories(
    tasks_roots: Iterable[Path],
    window_days: int = 14,
    threshold: int = 2,
    now: Optional[datetime] = None,
) -> Dict[str, List[str]]:
    """Count finding categories across distinct MRs in recent canonical findings files."""
    now = now or datetime.now()
    cutoff = (now - timedelta(days=window_days)).timestamp()
    cat_to_mrs: Dict[str, set] = {}
    for root in tasks_roots:
        r = Path(root)
        if not r.is_dir():
            continue
        for pattern in ("*/evidence/changelog/mr*_r*.findings.md", "pr_*/changelog/mr*_r*.findings.md"):
            for p in r.glob(pattern):
                try:
                    if p.stat().st_mtime < cutoff:
                        continue
                    doc = parse_findings(p.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    continue
                m = ROUND_FILE_RE.match(p.name)
                mr_key = f"{p.parent.parent.parent.name}:mr{m.group(1) if m else p.stem}"
                for f in doc["findings"]:
                    cat = f.get("category") or ""
                    if cat and cat != "other":
                        cat_to_mrs.setdefault(cat, set()).add(mr_key)
    return {c: sorted(m) for c, m in sorted(cat_to_mrs.items()) if len(m) >= threshold}


_LEGACY_TEMPLATE_ALIASES = {
    "gitlab_review.md": "pr_review.md",
    "gitlab_re_review.md": "pr_re_review.md",
    "gitlab_approved.md": "pr_approved.md",
    "clickup_review_status.md": "tracker_review_status.md",
    "clickup_merged.md": "tracker_merged.md",
    "clickup_pm_et.md": "tracker_pm_et.md",
}


def render_resource_template(template_name: str, values: Dict[str, str]) -> str:
    """Load a Markdown template from `resources/templates/` and substitute `{key}` tokens safely."""
    resolved_name = _LEGACY_TEMPLATE_ALIASES.get(template_name, template_name)
    tpl_path = TEMPLATES_DIR / resolved_name
    if not tpl_path.is_file():
        raise FileNotFoundError(f"Resource template not found: {tpl_path}")
    text = tpl_path.read_text(encoding="utf-8")
    for k, v in values.items():
        text = text.replace(f"{{{k}}}", str(v))
    return text


def load_adversarial_probes() -> List[Dict[str, Any]]:
    """Load curated adversarial probe vectors from `resources/data/adversarial_probes.json`."""
    if not ADVERSARIAL_PROBES_FILE.is_file():
        return []
    try:
        data = json.loads(ADVERSARIAL_PROBES_FILE.read_text(encoding="utf-8"))
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
    except Exception:
        return []


_SURFACE_PATH_HINTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("auth_session", ("/auth/", "/guards/", "/policy/", "/policies/", "route-policies", "/rbac/", "/acl/", "/session", "/login")),
    ("payments_money", ("/payment", "/billing/", "/checkout/", "webhook", "ipn", "refund", "payout", "withdraw", "ledger", "escrow", "pricing")),
    ("storage_upload", ("/storage/", "upload", "presign", "avatar", "document", "media-cdn")),
    ("db_migrations", ("/migrations/", ".sql", "/schema/")),
    ("iac_edge_headers", ("sst.config", "/infra/", "wrangler.", "cloudflare", ".tf", "next.config.", "helmet", "cors", ".gitlab-ci.yml", ".github/workflows/")),
    ("html_sanitizer", ("sanitize", "/content/src/html", "richtext", "rich-text", "xss")),
    ("rate_limit_crypto", ("rate-limit", "rate_limit", "throttle", "crypto", "cipher", "encrypt")),
    ("workers_cron", ("/jobs/", "worker", "cron", "queue", "sqs", "scheduler")),
    ("deps_supply_chain", ("package.json", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "composer.json", "composer.lock", "pyproject.toml", "poetry.lock", "requirements.txt")),
)

_SURFACE_CONTENT_RES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("auth_session", re.compile(r"\b(?:requireAuth|requireRole|getSession|disableCookieCache|trustedOrigins|crossSubDomainCookies|additionalFields|session_lifetime|jwt\.verify|bcrypt|argon2)\b")),
    ("payments_money", re.compile(r"\b(?:createHmac|timingSafeEqual|SecureHash|webhook|ipn|refund|payout|withdrawal|ledger|escrow|idempotencyKey)\b")),
    ("storage_upload", re.compile(r"\b(?:presign|getSignedUrl|PutObject|GetObject|verifyObjectUploaded|fileFilter|multer)\b")),
    ("db_migrations", re.compile(r"(?i)\b(?:ALTER\s+TABLE|CREATE\s+TABLE|DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE)\b")),
    ("iac_edge_headers", re.compile(r"(?:Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|Access-Control-Allow-Origin|BlockPublicAcls|cloudfront|iam\.Policy)")),
    ("html_sanitizer", re.compile(r"(?:dangerouslySetInnerHTML|innerHTML|outerHTML|v-html|srcDoc|srcdoc|parseFragment|DOMPurify|sanitizeHtml)")),
    ("rate_limit_crypto", re.compile(r"(?:x-forwarded-for|x-real-ip|rateLimit|createCipheriv|AES-GCM|crypto\.subtle)")),
)

_LOW_ONLY_EXTS = (
    ".md", ".txt", ".css", ".scss", ".sass", ".less", ".svg",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".ico",
)


def classify_risk_surfaces(
    changed_paths: Iterable[str],
    added_blob: str = "",
    removed_blob: str = "",
    critical_path_patterns: Optional[Iterable[str]] = None,
    security_profile: str = "standard",
) -> Dict[str, Any]:
    """Deterministically classify security surfaces and risk tier (`LOW` | `MEDIUM` | `CRITICAL`)."""
    paths = [p.replace("\\", "/").strip() for p in changed_paths if p and p.strip()]
    diff_blob = f"{added_blob or ''}\n{removed_blob or ''}"
    surfaces: List[str] = []
    critical_files: List[str] = []

    def _add_surface(name: str) -> None:
        if name not in surfaces:
            surfaces.append(name)

    def _add_crit_file(path_str: str) -> None:
        if path_str not in critical_files:
            critical_files.append(path_str)

    crit_pats = [str(pat).strip() for pat in (critical_path_patterns or []) if str(pat).strip()]

    for p in paths:
        low_p = "/" + p.lower().lstrip("/")
        base_p = Path(p).name.lower()
        for surf, hints in _SURFACE_PATH_HINTS:
            if any((h in low_p) or (base_p == h) or low_p.endswith(h) for h in hints):
                _add_surface(surf)
                if surf != "deps_supply_chain" or security_profile == "strict":
                    _add_crit_file(p)
        if crit_pats and any(fnmatch.fnmatch(p, pat) or fnmatch.fnmatch("/" + p.lstrip("/"), pat) for pat in crit_pats):
            _add_surface("custom_critical_path")
            _add_crit_file(p)

    for surf, pat in _SURFACE_CONTENT_RES:
        if pat.search(diff_blob):
            _add_surface(surf)

    crit_surfaces = [s for s in surfaces if s != "deps_supply_chain" or security_profile == "strict"]
    if crit_surfaces or critical_files:
        tier = "CRITICAL"
    elif paths and all(p.lower().endswith(_LOW_ONLY_EXTS) or "/locales/" in ("/" + p.lower()) for p in paths):
        tier = "LOW"
    else:
        tier = "MEDIUM"

    return {
        "detected_risk_tier": tier,
        "security_surfaces": surfaces,
        "critical_files": critical_files[:30],
        "fast_track_allowed": tier == "LOW",
    }


def select_adversarial_probes(
    changed_paths: Iterable[str],
    added_lines_blob: str = "",
    limit: int = 6,
) -> List[Dict[str, Any]]:
    """Return adversarial probe checklists relevant to changed risk surfaces (content OR path hints, security-first)."""
    paths = [p.replace("\\", "/").lower() for p in changed_paths if p]
    blob = added_lines_blob or ""
    candidates: List[Tuple[int, int, Dict[str, Any]]] = []
    for idx, item in enumerate(load_adversarial_probes()):
        c_hints = item.get("content_hints") or []
        p_hints = [str(h).lower() for h in (item.get("path_hints") or []) if h]
        content_match = False
        if c_hints:
            for pat in c_hints:
                if not pat:
                    continue
                try:
                    if re.search(str(pat), blob, re.IGNORECASE):
                        content_match = True
                        break
                except re.error:
                    continue
        path_match = bool(p_hints and any(h in p for p in paths for h in p_hints))
        if content_match or path_match:
            prio = int(item.get("priority") if isinstance(item.get("priority"), (int, float)) else 50)
            candidates.append(
                (
                    prio,
                    idx,
                    {
                        "id": str(item.get("id") or ""),
                        "surface": str(item.get("surface") or ""),
                        "probes": [str(x) for x in (item.get("probes") or [])],
                    },
                )
            )
    candidates.sort(key=lambda t: (t[0], t[1]))
    return [entry for _, _, entry in candidates[:limit]]


def scaffold_findings_file(
    changelog_dir: Path,
    iid: int,
    round_num: int,
    short_sha: str,
    receipt: Optional[Dict[str, Any]] = None,
    prev_doc: Optional[Dict[str, Any]] = None,
    language: str = "",
    overwrite: bool = False,
) -> Path:
    """Create the canonical findings skeleton for a round (carrying forward prior open items)."""
    out = Path(changelog_dir) / f"mr{iid}_r{round_num}.findings.md"
    if out.exists() and not overwrite:
        return out
    block = render_verification_block(receipt) if receipt else {"passed": [], "failed": [], "not_run": []}
    if prev_doc:
        for g in prev_doc.get("verification", {}).get("not_run") or []:
            if _gate_key(g) not in {_gate_key(x) for x in block["passed"] + block["failed"] + block["not_run"]}:
                block["not_run"].append(g)
    runtime = "NOT VERIFIED (list checks handed to QA/dev)" if (receipt or {}).get("ui_affecting") else "N/A"
    risk_tier = str((receipt or {}).get("detected_risk_tier") or (prev_doc or {}).get("risk_tier") or "MEDIUM").upper()
    if risk_tier not in RISK_TIERS:
        risk_tier = "MEDIUM"
    prev_probes = str((prev_doc or {}).get("security_probes") or "").strip()
    if risk_tier == "CRITICAL":
        security_probes = prev_probes if (prev_probes and prev_probes.lower() not in ("n/a", "none")) else "PENDING (record adversarial probe inputs & results before APPROVED)"
    else:
        security_probes = prev_probes or "N/A"
    body_lines: List[str] = []
    carried = 0
    for pf in (prev_doc or {}).get("findings") or []:
        if pf["status"] in ("resolved", "waived", "deferred"):
            continue
        carried += 1
        cat = f" [{pf['category']}]" if pf.get("category") else ""
        body_lines += [
            f"## {pf['id']} [{pf['severity']}] [{pf['tag']}]{cat} {pf['title']}",
            f"- Location: {pf.get('location') or '`path:line`'}",
            f"- Scenario: {pf.get('scenario') or 'TBD'}",
            f"- Fix: {pf.get('fix') or 'TBD'}",
            "- Status: open",
            "",
        ]
    if not carried:
        body_lines += [
            "## F1 [Must Fix] [dev-bug] [other] Title — impact",
            "- Location: `path/to/file:line`",
            "- Scenario: concrete failure scenario",
            "- Fix: fix direction + existing helper/pattern",
            "- Status: open",
            "",
        ]
    content = render_resource_template(
        "findings.md",
        {
            "iid": str(iid),
            "round_num": str(round_num),
            "short_sha": short_sha,
            "language": language or "vi",
            "runtime": runtime,
            "risk_tier": risk_tier,
            "security_probes": security_probes,
            "verification_block": format_verification_block(block),
            "findings_body": "\n".join(body_lines).rstrip(),
        },
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content.rstrip() + "\n", encoding="utf-8")
    return out
