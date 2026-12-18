# Optional Review & Handover Comment Templates (`references/comment_templates.md`)

All templates (A–E) and commenting channels (**GitLab**, **ClickUp**, **Both**, or **None**) are **optional** depending on the project workflow and task type:
- **Canonical Findings SSOT**: Store one canonical file per round at `<task_dir>/evidence/changelog/mr<IID>_r<N>.findings.md` with stable IDs `F1..Fn`, severity, root-cause tag (`dev-bug` | `spec-gap` | `guardrail-gap`), category, and lifecycle status. Raw scaffold templates live in `resources/templates/*.md` and are loaded by `cr.py clickup-draft --findings ...`; validate channel sync with `--dry-run --findings`.
- **GitLab only** (internal/personal repos without ClickUp tracking, or Request Changes rounds): use Template A/B (or inline text) + `cr.py gitlab-comment`, or `--lgtm` / no comment on clean merge via `cr.py ship --channel gitlab`.
- **ClickUp only** (projects prohibiting GitLab review comments via `CONSTRAINTS.md`, repos already merged externally, or PM scope/ET escalation): use Template A2 (`--kind review-status` for Request Changes with `internal reviewed/merged` status), Template D, or Template E + `cr.py clickup-post` / `cr.py ship --channel clickup`.
- **Both GitLab + ClickUp (De-Duplicated)**: GitLab receives full findings (<= 4 lines per finding); ClickUp receives a compact summary (`<= clickup_max_lines`, default 15 lines) with `Verdict:` first, severity counts, open Must Fix titles, and a link to the full GitLab MR note — never duplicate full findings across both channels.

**Formatting Rules (when using templates)**:
- **Verdict-First Line 1**: Every comment MUST open (after any `@mention`) with `Verdict: REQUEST CHANGES | APPROVED | APPROVED WITH FOLLOW-UPS | BLOCKED`. Workflow KPI status moves below the verdict (`Workflow status: ...`).
- **Single Language Per Round**: Resolve `review.comment_language` once per round and apply it consistently to both canonical findings and channel drafts.
- **4-Line Finding Shape (MR / PR Comments)**: Concise and actionable — line 1 `**[F<n>] <Title — impact>**` (`path/to/file:line`), line 2 failure scenario (1 line), line 3 `**Fix**:` direction + repo helper to reuse. No paragraph > 3 lines.
- **ClickUp Comments**: Follow `task-sync` governance (when configured) — native `@mention`, Vietnamese pronouns from `task-sync-tool/config.json -> clickup.member_salutations`, **zero** local filesystem paths, and **zero** emojis in ET/status notes.

---

## SSOT Template Index (`resources/templates/*.md`)

All draft templates are maintained once in `resources/templates/` and scaffolded via `cr.py clickup-draft`:

| Template | Channel / Purpose | SSOT Source | Output Path (`<task_dir>/evidence/changelog/`) | CLI Command |
| :--- | :--- | :--- | :--- | :--- |
| **Canonical** | Per-round SSOT (`F1..Fn`, 3-bucket Verification) | [`findings.md`](../resources/templates/findings.md) | `mr<IID>_r<N>.findings.md` | `cr.py clickup-draft <ID> --kind findings --iid <IID> [--round N]` |
| **Template A** | GitLab Round 1 Request Changes | [`gitlab_review.md`](../resources/templates/gitlab_review.md) | `mr<IID>_review.md` | `cr.py clickup-draft <ID> --kind review --iid <IID> [--findings FILE]` |
| **Template A2** | ClickUp-only / KPI Request Changes (`INTERNAL REVIEWED/MERGED`) | [`clickup_review_status.md`](../resources/templates/clickup_review_status.md) | `mr<IID>_review_status.md` | `cr.py clickup-draft <ID> --kind review-status --iid <IID> [--findings FILE]` |
| **Template B** | GitLab Round N Re-Review Request Changes | [`gitlab_re_review.md`](../resources/templates/gitlab_re_review.md) | `mr<IID>_review_r<N>.md` | `cr.py clickup-draft <ID> --kind re-review --iid <IID> --round <N> [--findings FILE]` |
| **Template C** | GitLab Approved / Approved with Follow-ups | [`gitlab_approved.md`](../resources/templates/gitlab_approved.md) | `mr<IID>_approved.md` | `cr.py clickup-draft <ID> --kind approved --iid <IID> [--findings FILE]` |
| **Template D** | ClickUp `INTERNAL REVIEWED/MERGED` (merged) | [`clickup_merged.md`](../resources/templates/clickup_merged.md) | `internal_reviewed_merged.md` | `cr.py clickup-draft <ID> --kind merged --iid <IID> [--findings FILE] [--note-url URL]` |
| **Template E** | ClickUp PM Scope / ET Escalation *(spec gaps only — never dev bugs)* | [`clickup_pm_et.md`](../resources/templates/clickup_pm_et.md) | `comment_pm_et.md` | `cr.py clickup-draft <ID> --kind pm-et --iid <IID> --pm <NAME> --hours <XH>` |

*(Write GitLab comments in English when collaborating with external/international developers; validate all ClickUp drafts with `cr.py clickup-post <ID> --file ... --findings ... --dry-run` before posting.)*
