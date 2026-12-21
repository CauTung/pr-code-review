# Optional Review & Handover Comment Templates (`references/comment_templates.md`)

All templates (A–E) and commenting channels (**GitLab**, **ClickUp**, **Both**, or **None**) are **optional** depending on the project workflow and task type:
- **Canonical Findings SSOT**: Store one canonical file per round at `<task_dir>/evidence/changelog/mr<IID>_r<N>.findings.md` (or `.cr/pr_<IID>/changelog/mr<IID>_r<N>.findings.md` when running without ClickUp/task-sync) with stable IDs `F1..Fn`, severity, root-cause tag (`dev-bug` | `spec-gap` | `guardrail-gap`), category, and lifecycle status. Raw scaffold templates live in `resources/templates/*.md` and are loaded by `cr.py draft` / `cr.py tracker-draft` (alias: `clickup-draft`); validate channel sync with `--dry-run --findings`.
- **PR / MR only (GitLab default, GitHub, Bitbucket)** (repos without tracker sync, or Request Changes rounds): use Template A/B (or inline text) + `cr.py pr-comment` (`gitlab-comment`), or `--lgtm` / no comment on clean merge via `cr.py ship --channel pr`.
- **Tracker only (ClickUp default)** (projects prohibiting PR review comments via `CONSTRAINTS.md`, repos already merged externally, or PM scope/ET escalation): use Template A2 (`--kind review-status` for Request Changes with `internal reviewed/merged` status), Template D, or Template E + `cr.py tracker-post` (alias: `clickup-post`) / `cr.py ship --channel tracker`.
- **Both PR + Tracker (De-Duplicated)**: The PR/MR receives full findings (<= 4 lines per finding); the tracker receives a compact summary (`<= tracker_max_lines`, default 15 lines) with `Verdict:` first, severity counts, open Must Fix titles, and a link to the full PR note — never duplicate full findings across both channels.

**Formatting Rules (when using templates)**:
- **Verdict-First Line 1**: Every comment MUST open (after any `@mention`) with `Verdict: REQUEST CHANGES | APPROVED | APPROVED WITH FOLLOW-UPS | BLOCKED`. Workflow KPI status moves below the verdict (`Workflow status: ...`).
- **Single Language Per Round**: Resolve `review.comment_language` once per round and apply it consistently to both canonical findings and channel drafts.
- **4-Line Finding Shape (MR / PR Comments)**: Concise and actionable — line 1 `**[F<n>] <Title — impact>**` (`path/to/file:line`), line 2 failure scenario (1 line), line 3 `**Fix**:` direction + repo helper to reuse. No paragraph > 3 lines.
- **ClickUp Comments**: Follow `task-sync` governance (when configured) — native `@mention`, Vietnamese pronouns from `task-sync-tool/config.json -> clickup.member_salutations`, **zero** local filesystem paths, and **zero** emojis in ET/status notes.

---

## SSOT Template Index (`resources/templates/*.md`)

All draft templates are maintained once in `resources/templates/` and scaffolded via `cr.py draft` (standalone `.cr/` or `tasks/`) or `cr.py tracker-draft` (alias: `clickup-draft`, ClickUp task folder):

| Template | Channel / Purpose | SSOT Source | Output Path (`<task_dir>/evidence/changelog/` or `.cr/pr_<IID>/changelog/`) | CLI Command |
| :--- | :--- | :--- | :--- | :--- |
| **Canonical** | Per-round SSOT (`F1..Fn`, 3-bucket Verification) | [`findings.md`](../resources/templates/findings.md) | `mr<IID>_r<N>.findings.md` | `cr.py draft --kind findings --iid <IID> [--round N]` *(alias: `tracker-draft` / `clickup-draft <ID>`)* |
| **Template A** | PR / MR Round 1 Request Changes | [`pr_review.md`](../resources/templates/pr_review.md) | `mr<IID>_review.md` | `cr.py draft --kind review --iid <IID> [--findings FILE]` *(alias: `tracker-draft` / `clickup-draft <ID>`)* |
| **Template A2** | Tracker-only Request Changes (`INTERNAL REVIEWED/MERGED`) | [`tracker_review_status.md`](../resources/templates/tracker_review_status.md) | `mr<IID>_review_status.md` | `cr.py tracker-draft <ID> --kind review-status --iid <IID> [--findings FILE]` *(alias: `clickup-draft`)* |
| **Template B** | PR / MR Round N Re-Review Request Changes | [`pr_re_review.md`](../resources/templates/pr_re_review.md) | `mr<IID>_review_r<N>.md` | `cr.py draft --kind re-review --iid <IID> --round <N> [--findings FILE]` *(alias: `tracker-draft` / `clickup-draft <ID>`)* |
| **Template C** | PR / MR Approved / Approved with Follow-ups | [`pr_approved.md`](../resources/templates/pr_approved.md) | `mr<IID>_approved.md` | `cr.py draft --kind approved --iid <IID> [--findings FILE]` *(alias: `tracker-draft` / `clickup-draft <ID>`)* |
| **Template D** | Tracker `INTERNAL REVIEWED/MERGED` (merged) | [`tracker_merged.md`](../resources/templates/tracker_merged.md) | `internal_reviewed_merged.md` | `cr.py tracker-draft <ID> --kind merged --iid <IID> [--findings FILE] [--note-url URL]` *(alias: `clickup-draft`)* |
| **Template E** | Tracker PM Scope / ET Escalation *(spec gaps only — never dev bugs)* | [`tracker_pm_et.md`](../resources/templates/tracker_pm_et.md) | `comment_pm_et.md` | `cr.py tracker-draft <ID> --kind pm-et --iid <IID> --pm <NAME> --hours <XH>` *(alias: `clickup-draft`)* |

*(Write PR/MR comments in English when collaborating with external/international developers; validate drafts with `cr.py pr-comment <URL> --file ... --findings ... --dry-run` or `cr.py tracker-post <ID> --file ... --findings ... --dry-run` (alias: `clickup-post`) before posting.)*
