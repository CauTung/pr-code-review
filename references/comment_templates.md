# Optional Review & Handover Comment Templates (`references/comment_templates.md`)

All templates (A–E) and commenting channels (**GitLab**, **ClickUp**, **Both**, or **None**) are **optional** depending on the project workflow and task type:
- **Canonical Findings SSOT**: Store one canonical file per round at `<task_dir>/evidence/changelog/mr<IID>_r<N>.findings.md` with stable IDs `F1..Fn`, severity, root-cause tag (`dev-bug` | `spec-gap` | `guardrail-gap`), category, and lifecycle status. Render channel drafts from it (`cr.py clickup-draft --findings ...`) and validate sync with `--dry-run --findings`.
- **GitLab only** (internal/personal repos without ClickUp tracking, or Request Changes rounds): use Template A/B (or inline text) + `cr.py gitlab-comment`, or `--lgtm` / no comment on clean merge via `cr.py ship --channel gitlab`.
- **ClickUp only** (projects prohibiting GitLab review comments via `CONSTRAINTS.md`, repos already merged externally, or PM scope/ET escalation): use Template A2 (`--kind review-status` for Request Changes with `internal reviewed/merged` status), Template D, or Template E + `cr.py clickup-post` / `cr.py ship --channel clickup`.
- **Both GitLab + ClickUp (De-Duplicated)**: GitLab receives full findings (<= 4 lines per finding); ClickUp receives a compact summary (`<= clickup_max_lines`, default 15 lines) with `Verdict:` first, severity counts, open Must Fix titles, and a link to the full GitLab MR note — never duplicate full findings across both channels.

**Formatting Rules (when using templates)**:
- **Verdict-First Line 1**: Every comment MUST open (after any `@mention`) with `Verdict: REQUEST CHANGES | APPROVED | APPROVED WITH FOLLOW-UPS | BLOCKED`. Workflow KPI status moves below the verdict (`Workflow status: ...`).
- **Single Language Per Round**: Resolve `review.comment_language` once per round and apply it consistently to both canonical findings and channel drafts.
- **4-Line Finding Shape (MR / PR Comments)**: Concise and actionable — line 1 `**[F<n>] <Title — impact>**` (`path/to/file:line`), line 2 failure scenario (1 line), line 3 `**Fix**:` direction + repo helper to reuse. No paragraph > 3 lines.
- **ClickUp Comments**: Follow `/task-sync` governance — native `@mention`, Vietnamese pronouns from `task-sync-tool/config.json -> clickup.member_salutations`, **zero** local filesystem paths, and **zero** emojis in ET/status notes.

---

## Template A *(Optional)* — Round 1 Review: Request Changes
Path: `<task_dir>/evidence/changelog/mr<IID>_review.md`

```markdown
### Verdict: REQUEST CHANGES

## Verification
- Ran & passed: <checks_run>, merge into <target_branch>
- Ran & failed: none
- Not run: <gate_or_runtime> (<reason>)

### 1. Must Fix

- **[F1] <Concise issue summary — impact>** (`<path/to/file>:<line_range>`)
  - <1-line root cause and concrete failure scenario.>
  - **Fix**: <Concrete fix direction or repo helper to reuse.>

### 2. Should Fix *(omit if none)*

- **[F2] <Concise summary>** (`<path/to/file>:<line_range>`)
  - <Why needed and concrete fix direction.>

### 3. Spec Gap / Follow-up *(recommend separate ticket/CR — omit if none)*

- **[F3] <Spec delta summary>** (`<path/to/file>:<line_range>`): Track in a separate ticket/CR (out-of-band by default).

### 4. Nice-to-fix *(non-blocking — omit if none)*

- **[F4]** `<path/to/file>:<line_range>`: <Concise non-blocking polish note.>
```

*(Write in English when collaborating with external/international developers.)*

---

## Template A2 *(Optional — ClickUp-Only / KPI Workflow)* — Request Changes with `INTERNAL REVIEWED/MERGED` Status
Path: `<task_dir>/evidence/changelog/mr<IID>_review_status.md`

*(Generate via `cr.py clickup-draft <TASK_ID> --kind review-status --findings ...` and validate with `--status "internal reviewed/merged" --findings ... --dry-run`.)*

```markdown
@<dev_handle>

Verdict: REQUEST CHANGES
Workflow status: INTERNAL REVIEWED/MERGED

Pull Request:
- <MR_OR_PR_URL> (branch `<source_branch>` -> `<target_branch>`, commit `<short_sha>`, đã review — Request Changes, chưa merge)

Scope:
- <1 concise bullet summarizing the reviewed feature scope.>

Review focus:
- Open findings: Must Fix <N>, Should Fix <N>, Nice-to-fix <N>.
- **[F1] Must Fix**: <Concise blocker title (`path/to/file:line`)>.
- Full review detail: <MR_NOTE_URL_IF_BOTH>
- <Call> cập nhật xong đẩy commit mới rồi báo lại để re-review và merge nhé.

Lưu ý cần theo dõi: *(omit if none)*
- <Any DB migration, Admin config, or QA precondition before release.>
```

---

## Template B *(Optional)* — Round N Re-Review: Request Changes
Path: `<task_dir>/evidence/changelog/mr<IID>_review_r<N>.md`

```markdown
### Verdict: REQUEST CHANGES (Round <N>, `<short_sha>`)

## Verification
- Ran & passed: <checks_run>, merge into <target_branch>
- Ran & failed: none
- Not run: <carried_forward_or_none>

### Prior Findings Status
- [F1] <Prior item title> — `resolved`

### 1. Must Fix

- **[F2] <Concise regression or remaining issue>** (`<path/to/file>:<line_range>`)
  - <Exact root cause and failure scenario.>
  - **Fix**: <Exact fix direction.>

### 2. Nice-to-fix *(non-blocking — omit if none)*

- **[F3]** `<path/to/file>:<line_range>`: <Optional polish note.>
```

---

## Template C *(Optional)* — MR / PR Approved & Ready to Merge
Path: `<task_dir>/evidence/changelog/mr<IID>_approved.md` *(or pass `--lgtm` / omit comment on clean MRs)*

```markdown
### Verdict: APPROVED | APPROVED WITH FOLLOW-UPS
Runtime: VERIFIED (<screenshots/receipts>) | NOT VERIFIED (<checks handed to QA/dev>) | N/A

## Verification
- Ran & passed: <checks_run>, merge into <target_branch>
- Ran & failed: none
- Not run: none

Verified `<short_sha>`:
- [F1] <Resolved item summary> — `resolved`

### Deferred Follow-ups *(required when Verdict is APPROVED WITH FOLLOW-UPS — omit if none)*
- [F2] <Follow-up item> — deferred (<ticket/link>, <owner>)

**Pre-release / Deployment Notes:** *(omit if none)*
- <Actionable pre-release note: placeholder data/media to replace, Admin/env config required before cutover, etc.>
```

---

## Template D *(Optional — when updating ClickUp)* — `INTERNAL REVIEWED/MERGED`
Path: `<task_dir>/evidence/changelog/internal_reviewed_merged.md`

*(Pre-validate with `cr.py clickup-post <TASK_ID> --file ... --findings ... --status "internal reviewed/merged" --dry-run`.)*

```markdown
@<dev_handle>

Verdict: APPROVED | APPROVED WITH FOLLOW-UPS
Runtime: VERIFIED (<receipts>) | NOT VERIFIED (<checks handed to QA/dev>) | N/A
Workflow status: INTERNAL REVIEWED/MERGED

Pull Request:
- <MR_OR_PR_URL> (branch `<source_branch>` -> `<target_branch>`, commit `<short_sha>`, merged without deleting source branch)

Scope:
- <1 concise bullet summarizing delivered scope and resolved review items.>

Review focus:
- Open findings: Must Fix 0, Should Fix 0, Nice-to-fix <N>.
- Automated checks (`<checks_run>`) PASS; merged into `<target_branch>`.
- Full review detail: <MR_NOTE_URL_IF_BOTH>
- <Call> kiểm tra lại trên môi trường staging/preview rồi chuyển `ready for test` bàn giao QA kèm evidence nhé.

Lưu ý cần theo dõi: *(omit if none)*
- <[F2] Deferred follow-up — deferred (ticket/link, owner), or Admin/data/config precondition.>
```

---

## Template E *(Optional — when escalating spec gap)* — ClickUp PM Scope / ET
Path: `<task_dir>/evidence/changelog/comment_pm_et.md`

*(Strictly for genuine spec/SOW/design gaps approved by the user — NEVER mention or charge dev bugs.)*

```markdown
@<pm_name_or_handle>

<Self> cập nhật tình hình review MR #<IID> của task `<TASK_CODE>` (<Short Task Title>): task này cần bổ sung thêm **<X>h <Role>** cho dev (nâng tổng effort task từ `<old>h` lên `<new>h`).

**Lý do cần thêm <X>h:**
- <Concise explanation of the spec/SOW/design gap — zero mention of dev bugs:>
  - `<module_or_component>`: <What optional/extended capability is added and why it prevents UAT rework or breaking schema changes later.>
```
