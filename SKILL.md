---
name: pr-code-review
description: >-
  Use when the user asks to review an incoming GitLab Merge Request (MR), GitHub Pull Request (PR), or Bitbucket PR as a Reviewer / Tech Lead / Project Lead, re-review updated commits ("dev đã sửa, check lại"), post concise review comments, approve and merge MRs/PRs without deleting source branches, or update ClickUp status (internal reviewed/merged) and PM scope/ET notes via task-sync. Distinct from requesting-code-review (dev self-audit before opening a PR) and receiving-code-review (dev responding to review feedback).
---

# PR / MR Code Review & Merge Orchestrator (`pr-code-review`)

Portable, stack-agnostic Senior Tech Lead Code Review workflow powered by [`scripts/cr.py`](scripts/cr.py) (`CR="python3 <SKILL_DIR>/scripts/cr.py"` — use `python` on Windows).

<HARD-GATE>
1. **`cr.py` Fast Path**: Use `$CR review` and `$CR diff` instead of manual git/browser loops; **FORBIDDEN** to `git checkout` a dirty tree. Fall back to `cr.py gitlab-login` or `browser` only if `AUTH_REQUIRED` (exit `2`) persists after `gitlab-sync-chrome`.
2. **Project Context First**: Read both repo-local AND workspace-parent `AGENTS.md` / `CLAUDE.md` / `tasks/CONSTRAINTS.md`, plus ONLY the matching stack section(s) in `platform_lenses.md`. Obey project-defined channel rules (e.g. `clickup-only` when declared in `CONSTRAINTS.md`). Override machine paths via `config/local.json` (`config/local.example.json`) or env vars.
3. **Full Context, Large-PR Full-Read & Spec Audit**: Inspect full modified files, callers, and **sibling modules/contracts on `origin/<target>`** alongside `$CR diff` (never judge isolated `+/-` hunks alone). **Large-PR Full-Read Gate**: for `CRITICAL` PRs or `>20` source-file PRs, read every modified service/domain/dialog/test file in full and audit test setup for backdated/mocked assertions before issuing a verdict.
4. **Dev Bug vs Spec Gap**: NEVER ask PM for extra ET/budget to fix dev bugs or regressions. Escalate extra ET ONLY for genuine spec/SOW/design gaps after user confirmation.
5. **Draft-First & Human Gate**: Present verdict, trade-offs, findings, and target channel (`GitLab` / `ClickUp` / `Both` / `None`), then **STOP** until explicit approval before `gitlab-comment`, `gitlab-approve-merge`, `clickup-post`, or `ship`.
6. **SHA Lock & Preserve Source Branch**: Always pass `--expect-sha <VERIFIED_SHA>` on merge. Unless explicitly asked to delete, `cr.py` sets `remove_source_branch=false` BEFORE merging if `"Delete source branch"` was ticked, sets `should_remove_source_branch=false`, and verifies post-merge preservation (enforce manually on `browser` fallback).
7. **Optional Channels & Templates**: Templates A–E and channels (`GitLab` / `ClickUp` / `Both`) are **optional**. Validate ClickUp drafts via `$CR clickup-post --dry-run` (`in progress` Sequence Guard, `[JiraMR]` exemption, zero local paths).
</HARD-GATE>

## Senior Tech Lead Review Mindset

1. **Risk-Tiered Triage (Classify by Mechanism & Changed Logic — NEVER by File/Page Name)**:
   - `LOW` (copy/label/CSS spacing tweaks, visual display order — **even inside Checkout, Auth, or Payment templates** with zero execution/state/calculation changes): verify checks + quick visual/responsive sanity pass.
   - `MEDIUM` (bounded feature/UI/CRM/API without money/auth/migration invariants): full spec + sibling audit + state-transition walkthrough.
   - `CRITICAL` (changes to **execution logic, state invariants, or contracts** for Money/Payment calculation, AuthN/AuthZ/RBAC/Secrets, Transactional Order/Inventory writes, DB schema/migrations, or Breaking Core/Shared APIs): audit every caller, transaction, idempotency guard, race condition, and rollback path.
2. **Architecture, Placement & Platform-Native Gate (Before Line-by-Line)**:
   - **Platform OOTB Check First**: Does the platform, framework, CMS, or base theme *already support this natively* (setting/config, OOTB API, native HTML/CSS primitive, official hook)? Flag custom code reinventing native features; verify official docs / vendor code when unsure.
   - **Placement, Reuse & Longevity**: Does this fix root cause in the right architectural layer, reuse existing repo utilities/patterns, and follow [`platform_lenses.md`](references/platform_lenses.md)? Once live users save data, can this schema/contract evolve without breaking changes or data loss? Align on design **before** nitpicking lines if architecture is wrong.
3. **Blast Radius, Rollback & Scale**: Separate `Feature-Scoped` vs `Core/Shared` edits (audit all Core callers); verify safe degradation when Admin/DB data is unseeded, 3rd-party APIs timeout, or code rolls back; guard LCP/FCP (lazy-load hidden modals/tabs) and `10k+` item / 4G / double-submit / stale-async cases.
4. **Anti-Nitpick & 1-Round Mentoring**: Skip formatter/linter style noise and avoid demanding unrelated legacy rewrites inside a scoped ticket (note debt separately). Every `Must Fix` must state the **concrete failure scenario** + **exact existing repo helper/pattern** for 1-round resolution.

## 1. Fast CLI Map (`scripts/cr.py`)

```bash
CR="python3 <SKILL_DIR>/scripts/cr.py"  # use python on Windows
$CR review <MR_OR_PR_URL> [URL2 ...] [--repo DIR] [--task ID] [--since-sha PREV_SHA] [--skip-tests]
$CR diff <MR_OR_PR_URL_OR_REF> [--since-sha PREV_SHA] [--max-lines 300] [--files path1 ...] [--no-fetch]
$CR clickup-draft <TASK_ID> --kind <review|review-status|re-review|approved|merged|pm-et> --iid <IID> --mr-url <URL> --source <SRC> --target <TGT> --sha <SHA>
$CR ship <MR_URL> --channel <auto|gitlab|clickup|both|none> [--gitlab-file FILE | --lgtm | --gitlab-comment-text "..."] [--task ID --clickup-file FILE --status "internal reviewed/merged"] --expect-sha <SHA> [--dry-run]
$CR gitlab-sync-chrome | $CR gitlab-login [--url https://...]
$CR gitlab-comment <MR_URL> <--file FILE | --comment-text "...">
$CR gitlab-approve-merge <MR_URL> [--file FILE | --lgtm | --comment-text "..."] --expect-sha <SHA>
$CR clickup-post <TASK_ID> --file FILE [--status "..."] [--attach FILES] [--dry-run]
```

## 2. Streamlined 4-Step Workflow

1. **Intake & Machine Verify**: Run `$CR review <URL> [URL2 ...]` (returns `Detected Stack`, `Review Channel`, `Figma/Preview Links`, `Recent Notes`, parallel `.nvmrc`/workspace-aware quality gates, `Diff Risk`, `Reviewer Radar`, and Cross-MR overlap order). Read repo + parent workspace rules, `<task_dir>/00_clickup_ticket.md`, spec/Figma, and matching stack lens(es). **Local Test DB & Baseline Check**: if the PR touches DB/migrations/API and a local test DB (e.g. `DATABASE_URL_TEST`) is running, run targeted integration tests against the **test DB only**; attribute any pre-existing failures by checking `origin/<target>`. Inspect `$CR diff <URL> --no-fetch` (excludes generated snapshots/lockfiles by default), follow `Sibling Callers` / `Custom Events` / `Reviewer Radar`, and audit full files against **`requesting-code-review`** (Section 4) + [`review_checklist.md`](references/review_checklist.md).
2. **Trade-Offs, Verdict & Drafts**: On architectural/spec forks, present Option A vs Option B with measurable impact + **`(Recommended)`** first. Capture non-blocking QA/Go-Live preconditions (data/media, Admin toggles, preview checks). Select optional channel & draft ([`comment_templates.md`](references/comment_templates.md)):
   - *Request Changes*: `mr<IID>_review.md` (Template A) with `file:line`, failure scenario, `**Fix**:` (or reply inline). For ClickUp-only / KPI workflows that still transition status to `internal reviewed/merged` on Request Changes, use Template A2 (`clickup-draft --kind review-status`) and validate via `--dry-run`.
   - *Approved / Merge*: **Both** | **GitLab only** (`--channel gitlab`) | **ClickUp only** (`--channel clickup`) | **Merge only** (`--channel gitlab` without comment args); validate ClickUp draft via `--dry-run`. Present all findings/drafts and **wait for user confirmation**.
3. **Re-Review (`"dev đã sửa, check lại"`)**: Run `$CR review <MR_URL>` (auto-detects `last_reviewed_sha` from GitLab notes or local `.probes`/ClickUp fallback) + `$CR diff <URL> --no-fetch --since-sha <PREV_SHA>`. Verify prior blockers resolved without regressions; update `mr<IID>_review_r<N>.md` (Template B) if blockers remain, else Step 4.
4. **Ship After Approval**: Run `$CR gitlab-comment` (Request Changes, plus optional `comment_pm_et.md`) OR `$CR ship <MR_URL> --channel ... --expect-sha <VERIFIED_SHA>` and verify `state: merged` (or `merge_when_pipeline_succeeds`), `source_branch_preserved: True`, `source_branch_still_exists: True`, and ClickUp update if selected.

## 3. References

- [`references/platform_lenses.md`](references/platform_lenses.md) — Existing-codebase-first rule, Universal Stack-Agnostic Lens (Section 0), + 5 stack quick-refs.
- [`references/review_checklist.md`](references/review_checklist.md) — Cross-feature sibling audit, state-transition walkthrough, operational readiness, multi-PR ordering, Dev Bug vs Extra ET.
- [`references/comment_templates.md`](references/comment_templates.md) — Optional Templates A–E + channel selection guide (GitLab / ClickUp / Both).
- [`config/local.example.json`](config/local.example.json) — Copy to gitignored `config/local.json` for `workspaces_roots`, `task_sync_root`, `credentials_dir`, `default_gitlab_url`, or `forbidden_identity_terms`.
