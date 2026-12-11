# Optional Review & Handover Comment Templates (`references/comment_templates.md`)

All templates (A–E) and commenting channels (**GitLab**, **ClickUp**, **Both**, or **None**) are **optional** depending on the project workflow and task type:
- **GitLab only** (internal/personal repos without ClickUp tracking, or Request Changes rounds): use Template A/B (or inline text) + `cr.py gitlab-comment`, or `--lgtm` / no comment on clean merge via `cr.py ship --channel gitlab`.
- **ClickUp only** (projects prohibiting GitLab review comments via `CONSTRAINTS.md`, repos already merged externally, or PM scope/ET escalation): use Template A2 (`--kind review-status` for Request Changes with `internal reviewed/merged` status), Template D, or Template E + `cr.py clickup-post` / `cr.py ship --channel clickup`.
- **Both GitLab + ClickUp** (standard team sprint MR merge): use `cr.py ship --channel both` (e.g., Template C or `--lgtm` on GitLab + Template D on ClickUp).

**Formatting Rules (when using templates)**:
- **MR / PR Comments**: Concise, structured, and actionable for both humans and coding agents — cite exact `path/to/file:line`, 1–2 line root cause, and concrete `**Fix**:` direction.
- **ClickUp Comments**: Follow `/task-sync` governance — native `@mention`, Vietnamese pronouns from `task-sync-tool/config.json -> clickup.member_salutations`, **zero** local filesystem paths, and **zero** emojis in ET/status notes.

---

## Template A *(Optional)* — Round 1 Review: Request Changes
Path: `<task_dir>/evidence/changelog/mr<IID>_review.md`

```markdown
### Verdict: Request Changes

Automated checks on `<short_sha>` (`<checks_run>`, merge into `<target_branch>`) đều pass, nhưng cần xử lý các điểm dưới đây trước khi merge:

---

### 1. Must Fix

- **<Concise issue summary & impact>** (`<path/to/file>:<line_range>`)
  - <1-2 lines explaining root cause and exact failure condition.>
  - **Fix**: <Concrete fix direction, contract, or helper to reuse.>

---

### 2. Bổ sung theo Spec / Should Fix *(omit if none)*

- **<Concise summary>** (`<path/to/file>:<line_range>`)
  - <Why needed (spec alignment, lifecycle cleanup, schema sync, mobile payload).>
  - **Fix**: <Concrete fix direction.>

---

### 3. Nice-to-fix *(optional, không chặn merge — omit if none)*

- `<path/to/file>:<line_range>`: <Concise non-blocking polish note.>

---

Sau khi cập nhật, chạy lại `<project_quality_cmd>` rồi push để check lại nhé.
```

*(Write in English when collaborating with external/international developers.)*

---

## Template A2 *(Optional — ClickUp-Only / KPI Workflow)* — Request Changes with `INTERNAL REVIEWED/MERGED` Status
Path: `<task_dir>/evidence/changelog/mr<IID>_review_status.md`

*(Generate via `cr.py clickup-draft <TASK_ID> --kind review-status ...` and validate with `--status "internal reviewed/merged" --dry-run`.)*

```markdown
@<dev_handle>

Status update: INTERNAL REVIEWED/MERGED

Pull Request:
- <MR_OR_PR_URL> (branch `<source_branch>` -> `<target_branch>`, commit `<short_sha>`, đã review — Request Changes, chưa merge)

Scope:
- <1-2 concise bullets summarizing the reviewed feature scope and quality gate summary.>

Review focus:
- **Must Fix**: <Concise blocker description (`path/to/file:line`) and fix direction.>
- **Should Fix**: <Concise non-critical item (`path/to/file:line`) and fix direction.>
- <Call> cập nhật xong đẩy commit mới rồi báo lại để re-review và merge nhé.

Lưu ý cần theo dõi: *(omit if none)*
- <Any DB migration, Admin config, or QA precondition before release.>
```

---

## Template B *(Optional)* — Round N Re-Review: Request Changes
Path: `<task_dir>/evidence/changelog/mr<IID>_review_r<N>.md`

```markdown
### Round <N> Review (`<short_sha>`) — Request Changes

Các mục từ Round <N-1> (`<comma-separated resolved items>`) đã được xử lý đầy đủ và pass toàn bộ quality gate (`<checks_run>`, merge clean vào `<target_branch>`).

Chỉ còn **<count> điểm** cần xử lý trước khi merge:

#### Must Fix

- **<Concise regression or remaining issue>** (`<path/to/file>:<line_range>`)
  - <Exact root cause.>
  - **Fix**: <Exact fix direction.>

#### Nice-to-fix *(optional, không chặn merge — omit if none)*

- `<path/to/file>:<line_range>`: <Optional polish note.>
```

---

## Template C *(Optional)* — MR / PR Approved & Ready to Merge
Path: `<task_dir>/evidence/changelog/mr<IID>_approved.md` *(or pass `--lgtm` / omit comment on clean MRs)*

```markdown
### Verdict: APPROVED — Ready to Merge

Đã verify `<short_sha>` — toàn bộ các điểm review đã được xử lý đầy đủ:
- <Concise bullet summarizing verified fix 1>.
- <Concise bullet summarizing verified fix 2>.
- `<checks_run>` và merge vào `<target_branch>` đều PASS.

**Lưu ý trước Release / Deploy:** *(omit if none)*
- <Actionable pre-release note: placeholder data/media to replace, Admin/env config required before cutover, etc.>
```

---

## Template D *(Optional — when updating ClickUp)* — `INTERNAL REVIEWED/MERGED`
Path: `<task_dir>/evidence/changelog/internal_reviewed_merged.md`

*(Pre-validate with `cr.py clickup-post <TASK_ID> --file ... --status "internal reviewed/merged" --dry-run`.)*

```markdown
@<dev_handle>

Status update: INTERNAL REVIEWED/MERGED

Pull Request:
- <MR_OR_PR_URL> (branch `<source_branch>` -> `<target_branch>`, commit `<short_sha>`, merged without deleting source branch)

Scope:
- <1-2 concise bullets summarizing delivered scope and resolved review items.>

Review focus:
- Automated checks (`<checks_run>`) PASS (0 errors); đã approve và merge vào `<target_branch>` (<note CI/CD staging/preview target if applicable>).
- <Call> kiểm tra lại trên môi trường staging/preview rồi chuyển `ready for test` bàn giao QA kèm evidence nhé.

Lưu ý cần theo dõi: *(omit if none)*
- <Any Admin/data/config precondition or pre-go-live follow-up item.>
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
