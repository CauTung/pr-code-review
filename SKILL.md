---
name: pr-code-review
description: >-
  Use when the user asks to review an incoming GitLab Merge Request (MR), GitHub Pull Request (PR), or Bitbucket PR as a Reviewer / Tech Lead / Project Lead, re-review updated commits ("dev đã sửa, check lại"), post concise review comments, approve and merge MRs/PRs without deleting source branches, or update ClickUp status (internal reviewed/merged) and PM scope/ET notes via task-sync. Distinct from requesting-code-review (dev self-audit before opening a PR) and receiving-code-review (dev responding to review feedback).
---

# PR / MR Code Review & Merge Orchestrator (`pr-code-review`)

Portable, stack-agnostic Senior Tech Lead Code Review workflow powered by [`scripts/cr.py`](scripts/cr.py) (`CR="python3 <SKILL_DIR>/scripts/cr.py"` — use `python` on Windows).

<HARD-GATE>
1. **`cr.py` Fast Path**: Use `$CR review` and `$CR diff` instead of manual git/browser loops; **FORBIDDEN** to `git checkout` a dirty tree. Fall back to `cr.py gitlab-login` or `browser` only if `AUTH_REQUIRED` (exit `2`) persists after `gitlab-sync-chrome`.
2. **Project Context First**: Read both repo-local AND workspace-parent `AGENTS.md` / `CLAUDE.md` / `tasks/CONSTRAINTS.md`, plus ONLY the matching stack section(s) in `platform_lenses.md`. Obey project-defined channel rules (e.g. `clickup-only` when declared in `CONSTRAINTS.md`). Override machine paths and review policy knobs via `config/local.json` (`config/local.example.json`) or env vars.
3. **Full Context, Large-PR Full-Read & Spec Audit**: Inspect full modified files, callers, and **sibling modules/contracts on `origin/<target>`** alongside `$CR diff` (never judge isolated `+/-` hunks alone). **Large-PR Full-Read Gate**: for `CRITICAL` PRs or `>20` source-file PRs, read every modified service/domain/dialog/test file in full and audit test setup for backdated/mocked assertions before issuing a verdict.
4. **Dev Bug vs Spec Gap (Out-of-Band by Default)**: Classify every finding as `dev-bug` | `spec-gap` | `guardrail-gap`. `Spec Gap` items MUST NOT appear under Must Fix or Should Fix — place them in a separate `Spec Gap / Follow-up` section recommending a separate ticket/CR (inline in the current MR only if the user explicitly confirms; if inline is chosen, the next round reviews the new scope as fresh code, not delta). NEVER ask PM for extra ET/budget to fix dev bugs or regressions.
5. **Draft-First & Human Gate**: Present verdict, trade-offs, findings, and target channel (`GitLab` / `ClickUp` / `Both` / `None`), then **STOP** until explicit approval before `gitlab-comment`, `gitlab-approve-merge`, `clickup-post`, or `ship`.
6. **SHA Lock, Merge Ownership & Preserve Source Branch**: Default: reviewer merges via `$CR ship --expect-sha <VERIFIED_SHA>`. Unless explicitly asked to delete, `cr.py` sets `remove_source_branch=false` BEFORE merging if `"Delete source branch"` was ticked, sets `should_remove_source_branch=false`, and verifies post-merge preservation (enforce manually on `browser` fallback). If project rules or the user delegate merging to the dev, the review comment MUST state the verified SHA and required merge settings (keep source branch), and the reviewer MUST run `$CR verify-merge <URL> --expect-sha <VERIFIED_SHA>` before posting final status.
7. **Canonical Findings SSOT & Optional Channels**: Maintain one canonical findings file per round (`<task_dir>/evidence/changelog/mr<IID>_r<N>.findings.md`) with stable IDs `F1..Fn`. Render optional GitLab / ClickUp drafts from that file in one consistent language (`review.comment_language`) and validate via `--dry-run --findings` (`in progress` Sequence Guard, `[JiraMR]` exemption, zero local paths, `Verdict:` first, and channel sync).
8. **Reviewer Secret Hygiene**: Never echo credentials or tokens in shell commands (pass via env or credentials files). `cr.py` masks token-like values in printed output and `.probes/*.json`.
</HARD-GATE>

## Senior Tech Lead Review Mindset

1. **Risk-Tiered Triage (Classify by Mechanism & Changed Logic — NEVER by File/Page Name)**:
   - `LOW` (copy/label/CSS spacing tweaks, visual display order — **even inside Checkout, Auth, or Payment templates** with zero execution/state/calculation changes): verify checks + quick visual/responsive sanity pass.
   - `MEDIUM` (bounded feature/UI/CRM/API without money/auth/migration invariants): full spec + sibling audit + state-transition walkthrough.
   - `CRITICAL` (changes to **execution logic, state invariants, or contracts** for Money/Payment calculation, AuthN/AuthZ/RBAC/Secrets, Transactional Order/Inventory writes, DB schema/migrations, or Breaking Core/Shared APIs): audit every caller, transaction, idempotency guard, race condition, and rollback path.
   - **UI-Affecting Runtime Verification Gate**: When `cr.py` flags `UI Affecting: YES` (user-facing rendering/interaction), every verdict MUST include `Runtime: VERIFIED (<screenshots/receipts via repo-browser-session or preview>)` or `Runtime: NOT VERIFIED (<exact checks transferred to QA/dev before ready-for-test>)`. Approval with `NOT VERIFIED` MUST state it on line 2 of the verdict (never buried at the bottom).
2. **Architecture, Placement & Platform-Native Gate (Before Line-by-Line)**:
   - **Platform OOTB Check First**: Does the platform, framework, CMS, or base theme *already support this natively* (setting/config, OOTB API, native HTML/CSS primitive, official hook)? Flag custom code reinventing native features; verify official docs / vendor code when unsure.
   - **Placement, Reuse & Longevity**: Does this fix root cause in the right architectural layer, reuse existing repo utilities/patterns, and follow [`platform_lenses.md`](references/platform_lenses.md)? Once live users save data, can this schema/contract evolve without breaking changes or data loss? Align on design **before** nitpicking lines if architecture is wrong.
3. **Blast Radius, Rollback & Scale**: Separate `Feature-Scoped` vs `Core/Shared` edits (audit all Core callers); verify safe degradation when Admin/DB data is unseeded, 3rd-party APIs timeout, or code rolls back; guard LCP/FCP (lazy-load hidden modals/tabs) and `10k+` item / 4G / double-submit / stale-async cases.
4. **Severity Calibration (Merge-Blocking Test) & 1-Round Mentoring**: Skip formatter/linter style noise and avoid demanding unrelated legacy rewrites inside a scoped ticket. A finding is `Must Fix` ONLY if it passes the **Merge-Blocking Test**: *(1) realistic user/data/security failure on a reachable path, OR (2) violation of an explicit AC, OR (3) failing quality gate* — category alone (a11y, layout, editor lifecycle, docs) never auto-qualifies. Soft cap: **5 Must Fix items** (if exceeded, re-triage or add `Must Fix justification:`). Every finding is max **4 lines**: Title (impact) / Location / Failure scenario / **Fix** (reusing exact repo helper/pattern).

## 1. Fast CLI Map (`scripts/cr.py`)

```bash
CR="python3 <SKILL_DIR>/scripts/cr.py"  # use python on Windows
$CR review <MR_OR_PR_URL> [URL2 ...] [--repo DIR] [--task ID] [--since-sha PREV_SHA] [--skip-tests]
$CR diff <MR_OR_PR_URL_OR_REF> [--since-sha PREV_SHA] [--max-lines 300] [--files path1 ...] [--no-fetch]
$CR clickup-draft <TASK_ID> --kind <findings|review|review-status|re-review|approved|merged|pm-et> --iid <IID> [--round N] --mr-url <URL> --source <SRC> --target <TGT> --sha <SHA> [--findings FILE] [--note-url URL]
$CR ship <MR_URL> --channel <auto|gitlab|clickup|both|none> [--gitlab-file FILE | --lgtm | --gitlab-comment-text "..."] [--task ID --clickup-file FILE --status "internal reviewed/merged"] [--findings FILE] --expect-sha <SHA> [--dry-run]
$CR verify-merge <MR_URL> --expect-sha <SHA> [--allow-deleted-source-branch] [--json]
$CR gitlab-sync-chrome | $CR gitlab-login [--url https://...]
$CR gitlab-inspect <MR_URL>
$CR gitlab-comment <MR_URL> <--file FILE | --comment-text "..."> [--findings FILE] [--dry-run]
$CR gitlab-approve-merge <MR_URL> [--file FILE | --lgtm | --comment-text "..."] --expect-sha <SHA>
$CR clickup-status <TASK_ID> [--no-sync]
$CR clickup-post <TASK_ID> --file FILE [--status "..."] [--findings FILE] [--attach FILES] [--dry-run]
```

## 2. Streamlined 5-Step Workflow

1. **Intake & Machine Verify**: Run `$CR review <URL> [URL2 ...]` (returns `Detected Stack`, `Review Channel`, `UI Affecting`, `Prior Findings`, `Recurring Cat`, `Figma/Preview Links`, `Recent Notes`, parallel `.nvmrc`/workspace-aware quality gates, `Diff Risk`, `Reviewer Radar`, `Verification` 3-bucket block, and Cross-MR overlap order). Read repo + parent workspace rules, `<task_dir>/00_clickup_ticket.md`, spec/Figma, and matching stack lens(es). **Local Test DB & Baseline Check**: if the PR touches DB/migrations/API and a local test DB (e.g. `DATABASE_URL_TEST`) is running, run targeted integration tests against the **test DB only**; attribute any pre-existing failures by checking `origin/<target>`. Any "OK/verified" claim MUST cite its method (test name, probe input, or full file read); on security-sensitive surfaces (sanitizers, untrusted HTML/CSS, AuthZ, money), attempt >=1 adversarial bypass input before declaring OK. Inspect `$CR diff <URL> --no-fetch`, follow `Sibling Callers` / `Custom Events` / `Reviewer Radar`, and audit full files against **`requesting-code-review`** (Section 4) + [`review_checklist.md`](references/review_checklist.md).
2. **Canonical Findings, Trade-Offs & Channel Drafts**: On architectural/spec forks, present Option A vs Option B with measurable impact + **`(Recommended)`** first. Capture non-blocking QA/Go-Live preconditions. Record findings in canonical `mr<IID>_r<N>.findings.md` (`Verdict:` first, `SHA:`, `Language:`, `Runtime:`, 3-bucket `## Verification`, `F1..Fn` tagged `[dev-bug|spec-gap|guardrail-gap]` + generic category), then render optional channel drafts ([`comment_templates.md`](references/comment_templates.md)):
   - *Request Changes*: `mr<IID>_review.md` (Template A) with `<=4` lines/finding and `Spec Gap / Follow-up` kept separate. For ClickUp-only / KPI workflows that still transition status to `internal reviewed/merged` on Request Changes, use Template A2 (`clickup-draft --kind review-status --findings ...`) and validate via `--dry-run --findings`.
   - *Channel `Both` De-Duplication*: GitLab receives full findings; ClickUp receives a compact summary (`<= clickup_max_lines`, default 15 lines) with `Verdict:` first, counts, Must Fix titles, and the GitLab note link.
   - *Approved / Merge*: **Both** | **GitLab only** | **ClickUp only** | **Merge only**; validate drafts via `--dry-run --findings`, present all findings/drafts, and **wait for user confirmation**.
3. **Re-Review (`"dev đã sửa, check lại"`)**: Run `$CR review <MR_URL>` (auto-loads `Prior Findings` and `last_reviewed_sha`) + `$CR diff <URL> --no-fetch --since-sha <PREV_SHA>`. Assign every prior finding ID a status: `resolved` | `regressed` | `waived (reason, by whom)` | `deferred (ticket/link, owner)`. Carry forward every `Not run` gate from earlier rounds — `APPROVED` is blocked while any Must Fix is open, any Should Fix is open without `waived`/`deferred`, or any prior `Not run` gate lacks an explicit waiver. Any `deferred` item switches verdict to `APPROVED WITH FOLLOW-UPS` and lists tracking links.
4. **Ship or Delegated Merge Verify**: Run `$CR gitlab-comment` (Request Changes, plus optional `comment_pm_et.md`) OR `$CR ship <MR_URL> --channel ... --findings ... --expect-sha <VERIFIED_SHA>` and verify `state: merged`, `source_branch_preserved: True`, `source_branch_still_exists: True`, and ClickUp update. If merge was delegated to dev, run `$CR verify-merge <MR_URL> --expect-sha <VERIFIED_SHA>` before posting final status.
5. **Recurring-Pattern Loop**: If `$CR review` reports `Recurring Cat` (`>= recurring_threshold` distinct MRs in `recurring_window_days`, default 2 MRs / 14 days), propose (draft only — wait for user approval before writing) 1 concise rule for `tasks/CONSTRAINTS.md` or the project's pre-PR checklist, tagging automatable gaps as `guardrail-gap`.

## 3. References

- [`references/platform_lenses.md`](references/platform_lenses.md) — Existing-codebase-first rule, Universal Stack-Agnostic Lens (Section 0), + 5 stack quick-refs.
- [`references/review_checklist.md`](references/review_checklist.md) — Cross-feature sibling audit, state-transition walkthrough, operational readiness, multi-PR ordering, Dev Bug vs Extra ET.
- [`references/comment_templates.md`](references/comment_templates.md) — Optional Templates A–E + channel selection guide (GitLab / ClickUp / Both).
- [`config/local.example.json`](config/local.example.json) — Copy to gitignored `config/local.json` for `workspaces_roots`, `task_sync_root`, `credentials_dir`, `default_gitlab_url`, or `forbidden_identity_terms`.
