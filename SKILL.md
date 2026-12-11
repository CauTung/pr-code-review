---
name: pr-code-review
description: >-
  Use when the user asks to review an incoming GitLab Merge Request (MR), GitHub Pull Request (PR), or Bitbucket PR as a Reviewer / Tech Lead / Project Lead, re-review updated commits ("dev đã sửa, check lại"), post concise review comments, approve and merge MRs/PRs without deleting source branches, or update ClickUp status (internal reviewed/merged) and PM scope/ET notes via task-sync. Distinct from requesting-code-review (dev self-audit before opening a PR) and receiving-code-review (dev responding to review feedback).
---

# PR / MR Code Review & Merge Orchestrator (`pr-code-review`)

Portable, stack-agnostic Senior Tech Lead Code Review workflow powered by [`scripts/cr.py`](scripts/cr.py) (`CR="python3 <SKILL_DIR>/scripts/cr.py"` — use `python` on Windows).

## Hard Gates (Mandatory)

<HARD-GATE>

1. **`cr.py` Fast Path**: Use `$CR review` and `$CR diff` instead of manual git/browser loops; never `git checkout` a dirty tree (fall back to `gitlab-login` or `browser` only if `AUTH_REQUIRED` persists after `gitlab-sync-chrome`).
2. **Project Context First**: Read repo-local and workspace-parent `AGENTS.md` / `CLAUDE.md` / `tasks/CONSTRAINTS.md` plus only the matching stack section in `platform_lenses.md`, obeying channel rules and `config/local.json` overrides.
3. **Full Context & Large-PR Gate**: Audit full modified files, callers, and `origin/<target>` siblings; for `CRITICAL` or `>20` source-file PRs, read every modified service, domain, dialog, and test file in full and verify test authenticity before issuing a verdict.
4. **Dev Bug vs Spec Gap**: Tag every finding `dev-bug` | `spec-gap` | `guardrail-gap`; keep `Spec Gap` out of Must Fix/Should Fix in `Spec Gap / Follow-up` recommending a separate ticket/CR, never charge PM extra ET for dev bugs, and treat user-approved inline scope additions as fresh code on the next round.
5. **Draft-First & Human Gate**: Present verdict, trade-offs, findings, and target channel (`GitLab` | `ClickUp` | `Both` | `None`), then **STOP** until explicit user approval before posting, merging, or writing `tasks/CONSTRAINTS.md`.
6. **Merge Ownership & Branch Safety**: Reviewer merges via `$CR ship --expect-sha` preserving the source branch by default; if merging is delegated to the dev, state the verified SHA and keep-branch requirement in the review comment and run `$CR verify-merge` before posting final status.
7. **Canonical Findings SSOT**: Maintain one `mr<IID>_r<N>.findings.md` per round (`F1..Fn`), render optional channel drafts from it in one consistent language, and validate with `--dry-run --findings`.
8. **Secret Hygiene**: Never echo credentials or tokens in shell commands (pass via env or credentials files); `cr.py` masks token-like strings in CLI output and `.probes/*.json`.

</HARD-GATE>

## Senior Tech Lead Review Mindset

### 1. Risk-Tiered Triage *(classify by mechanism & changed logic — never by file/page name)*

| Tier | Scope | Required Depth |
| :--- | :--- | :--- |
| `LOW` | Copy, label, CSS spacing, or display-order tweaks (even in Checkout, Auth, or Payment templates) with zero logic/state/calculation changes | Quality gates + quick visual/responsive check |
| `MEDIUM` | Bounded feature, UI, CRM, or API change without money, auth, or migration invariants | Full spec + sibling audit + state-transition walkthrough |
| `CRITICAL` | Execution logic, state invariants, or contracts for Money/Payments, AuthN/AuthZ/RBAC/Secrets, Transactional Order/Inventory writes, DB migrations, or Breaking Core APIs | Audit every caller, transaction, idempotency guard, race condition, and rollback path |

### 2. Core Engineering & Runtime Gates

- **Runtime Verification Gate (UI-Affecting)**: When `cr.py` reports `UI Affecting: YES`, every verdict MUST include `Runtime: VERIFIED (<screenshots/receipts via repo-browser-session or preview>)` or `Runtime: NOT VERIFIED (<checks transferred to QA/dev>)` — approvals with `NOT VERIFIED` MUST state it on line 2 of the verdict.
- **Architecture & Platform-Native First**: Before line-by-line review, check whether the platform/framework/CMS supports the behavior natively; verify root-cause placement, repo helper reuse, and schema/upgrade longevity ([`platform_lenses.md`](references/platform_lenses.md)).
- **Blast Radius, Rollback & Scale**: Separate `Feature-Scoped` vs `Core/Shared` edits, verify safe fallback on missing seeds or 3rd-party timeouts, guard LCP/FCP (lazy-load hidden modals/tabs), and check `10k+` / 4G / double-submit / stale-async cases.
- **Severity Calibration (Merge-Blocking Test)**: Skip linter/style noise and unrelated legacy rewrites. A finding is `Must Fix` ONLY if it causes a *reachable user/data/security failure*, *violates an explicit AC*, or *fails a quality gate* — category alone never auto-qualifies. Soft cap: **5 Must Fix items** (re-triage or add `Must Fix justification:`). Keep every finding to `<=4` lines: Title (impact) / Location / Failure scenario / **Fix**.

## 1. Fast CLI Map (`scripts/cr.py`)

```bash
CR="python3 <SKILL_DIR>/scripts/cr.py"  # use python on Windows

# 1. Inspect & Diff
$CR review <MR_OR_PR_URL> [URL2 ...] [--repo DIR] [--task ID] [--since-sha PREV_SHA] [--skip-tests]
$CR diff <MR_OR_PR_URL_OR_REF> [--since-sha PREV_SHA] [--max-lines 300] [--files path1 ...] [--no-fetch]

# 2. GitLab Actions
$CR gitlab-sync-chrome | $CR gitlab-login [--url https://...]
$CR gitlab-inspect <MR_URL>
$CR gitlab-comment <MR_URL> <--file FILE | --comment-text "..."> [--findings FILE] [--dry-run]
$CR gitlab-approve-merge <MR_URL> [--file FILE | --lgtm | --comment-text "..."] --expect-sha <SHA>
$CR verify-merge <MR_URL> --expect-sha <SHA> [--allow-deleted-source-branch] [--json]

# 3. ClickUp & Ship
$CR clickup-status <TASK_ID> [--no-sync]
$CR clickup-draft <TASK_ID> --kind <findings|review|review-status|re-review|approved|merged|pm-et> --iid <IID> [--round N] --mr-url <URL> --source <SRC> --target <TGT> --sha <SHA> [--findings FILE] [--note-url URL]
$CR clickup-post <TASK_ID> --file FILE [--status "..."] [--findings FILE] [--attach FILES] [--dry-run]
$CR ship <MR_URL> --channel <auto|gitlab|clickup|both|none> [--gitlab-file FILE | --lgtm | --gitlab-comment-text "..."] [--task ID --clickup-file FILE --status "internal reviewed/merged"] [--findings FILE] --expect-sha <SHA> [--dry-run]
```

## 2. Streamlined 5-Step Workflow

1. **Intake & Machine Verify**:
   - Run `$CR review <URL> [URL2 ...]` and `$CR diff <URL> --no-fetch`, then apply Hard-Gate #2 and #3.
   - If the PR touches DB/migrations/API and a local test DB is available, run targeted tests against the **test DB only** and cross-check `origin/<target>` for pre-existing failures.
   - Cite the verification method (test name, probe input, or full file read) for every "OK/verified" claim, and attempt `>=1` adversarial bypass probe on security-sensitive surfaces before auditing against **`requesting-code-review`** (§4) and [`review_checklist.md`](references/review_checklist.md).

2. **Canonical Findings, Trade-Offs & Channel Drafts**:
   - On architectural/spec forks, compare Option A vs Option B with measurable impact and mark **`(Recommended)`** first.
   - Write the canonical `mr<IID>_r<N>.findings.md` (with 3-bucket `## Verification` block) and render optional channel drafts per [`comment_templates.md`](references/comment_templates.md) — on `Both`, GitLab gets full findings and ClickUp gets a compact summary + note link (`<= clickup_max_lines`).
   - Validate via `--dry-run --findings`, then pause at Hard-Gate #5.

3. **Re-Review (`"dev đã sửa, check lại"`)**:
   - Run `$CR review <MR_URL>` and `$CR diff <URL> --no-fetch --since-sha <PREV_SHA>`.
   - Set every prior finding ID to `resolved` | `regressed` | `waived (reason, by whom)` | `deferred (ticket/link, owner)` and carry forward all `Not run` gates.
   - `APPROVED` is blocked while any Must Fix is open, any Should Fix lacks `waived`/`deferred`, or any prior `Not run` gate lacks a waiver; any `deferred` item switches the verdict to `APPROVED WITH FOLLOW-UPS`.

4. **Ship or Delegated Verify**:
   - Post comments (`$CR gitlab-comment`) or execute `$CR ship --channel ... --findings ... --expect-sha <VERIFIED_SHA>` per Hard-Gate #6, confirming `state: merged` and source branch preservation.
   - If merging was delegated to the dev, run `$CR verify-merge <MR_URL> --expect-sha <VERIFIED_SHA>` before posting final status.

5. **Recurring-Pattern Loop**:
   - When `$CR review` surfaces `Recurring Cat` (`>= recurring_threshold` MRs in `recurring_window_days`), draft 1 concise rule for `tasks/CONSTRAINTS.md` or the project's pre-PR checklist (tagging automatable gaps `guardrail-gap`) and wait for approval per Hard-Gate #5.

## 3. References & Resources

- [`references/platform_lenses.md`](references/platform_lenses.md) — Universal Stack-Agnostic Lens (§0), 5 stack quick-refs, and config-driven diff-risk rule packs (`review.*`).
- [`references/review_checklist.md`](references/review_checklist.md) — Sibling audit, state-transition walkthrough, Merge-Blocking Test criteria, 3-bucket evidence matrix, recurring taxonomy, and Dev Bug vs Spec Gap rules.
- [`references/comment_templates.md`](references/comment_templates.md) — Canonical `findings.md` SSOT workflow, channel de-duplication, Verdict-first Templates A–E, and 4-line finding shape.
- [`resources/README.md`](resources/README.md) — Built-in stack `rule_packs/*.json`, SSOT `templates/*.md`, and `data/adversarial_probes.json`.
- [`config/local.example.json`](config/local.example.json) — Machine-local paths, `forbidden_identity_terms`, and `review` knobs (`comment_language`, `clickup_max_lines`, `must_fix_soft_cap`, `ui_path_patterns`, `builtin_rule_packs`, `risk_rule_packs`).
