# Changelog — `pr-code-review`

## `v2.2.0` — `2026-12-11`

- **Worktree Runtime, Monorepo & Diff Hygiene ([scripts/worktree_verify.py](scripts/worktree_verify.py)):**
  - Auto-resolve `.nvmrc` / `.node-version` / `engines.node` across `nvm`, `fnm`, `volta`, and `asdf` into `PATH` and run gates via non-login `bash -c` so injected Node versions are preserved.
  - Run `pnpm install --frozen-lockfile --prefer-offline` (with `--offline` fallback) inside detached worktrees for `pnpm-workspace.yaml` / `pnpm-lock.yaml` repos, and symlink workspace `node_modules` for npm/yarn/bun repos.
  - Exclude lockfiles and generated snapshots (`*_snapshot.json`, `*.snap`, `*.min.*`, `*.map`) from default diff budget, scope `format:check` to changed files with legacy-only warning fallback, and add non-blocking hygiene warnings for large binaries and internal estimation docs.
- **Multi-Repo Context, Monorepo Stack & ClickUp-Only Workflow ([scripts/repo_resolver.py](scripts/repo_resolver.py), [scripts/clickup_bridge.py](scripts/clickup_bridge.py), [scripts/cr.py](scripts/cr.py)):**
  - Discover workspace-parent `AGENTS.md` / `tasks/CONSTRAINTS.md` rules and auto-detect `clickup-only` review channel.
  - Detect frontend + backend stacks across `pnpm-workspace.yaml` / `workspaces` monorepos.
  - Fix comma-separated multi-assignee ClickUp salutation matching (prioritizing MR author), add `clickup-draft --kind review-status`, and infer fallback `last_reviewed_sha` from `.probes` / ClickUp comments.
- **Scanner Accuracy & Review Depth ([scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/context_radar.py](scripts/context_radar.py), [SKILL.md](SKILL.md), `references/`):**
  - Exempt safe ORM tagged-template SQL (`sql\`...\`` / `Prisma.sql\`...\``) from `SQL_INTERPOLATION` (synced with `process-task`) and prevent `HTML_INVALID_P_NESTING` from matching across `</p>`.
  - Add Large-PR Full-Read Gate, Test Authenticity Audit, Local Test DB & Baseline Attribution, Timezone Parity, Role-Based Payload Redaction, and Transaction Boundary / Lock Ordering guidance.

## `v2.1.0` — `2026-12-10`

- **Unified Review & Merge Orchestrator ([scripts/cr.py](scripts/cr.py)):**
  - `review`: 1-shot MR/PR intake, ClickUp task discovery, parallel isolated detached-worktree quality gates, diff risk scan, cross-feature context radar, and multi-MR overlap ordering.
  - `diff`: Token-budgeted diff viewer supporting full MR diffs and incremental Round-N commit deltas (`--since-sha`).
  - `ship`: 1-shot post-approval closeout across GitLab and/or ClickUp (`--channel auto|gitlab|clickup|both|none`) with `--expect-sha` lock.
- **Safety, Portability & Verification Modules:**
  - [scripts/gitlab_cdp.py](scripts/gitlab_cdp.py): Dual-transport GitLab REST API v4 + batched headless Chrome raw WebSocket CDP client, explicitly unchecking `Delete source branch` (`remove_source_branch=false`, `should_remove_source_branch=false`) before merging and verifying post-merge branch preservation.
  - [scripts/worktree_verify.py](scripts/worktree_verify.py): Isolated detached-worktree mergeability check, blacklist/secret/identity leak scan, token-budgeted diff extraction, and stack-auto-discovered quality gate runner.
  - [scripts/context_radar.py](scripts/context_radar.py): Cross-feature sibling caller, custom event contract, CSS stacking/specificity, and HTML/a11y trap radar.
  - [scripts/diff_risk_audit.py](scripts/diff_risk_audit.py): Diff-scoped scanner for security risks, infinite loops, quadratic complexity, and N+1 I/O on added (`+`) lines.
  - [scripts/clickup_bridge.py](scripts/clickup_bridge.py): Portable bridge to `task-sync-tool` enforcing ClickUp Sequential Status Flow, MR-dedicate exemption, Vietnamese salutations, and zero-local-path validation.
  - [scripts/repo_resolver.py](scripts/repo_resolver.py) & [scripts/env_paths.py](scripts/env_paths.py): Cross-OS workspace, credential, and sibling-skill discovery with `config/local.example.json` overrides and zero hardcoded machine paths.
- **Documentation & Regression Suite:**
  - Added [SKILL.md](SKILL.md), [skill.json](skill.json), [references/platform_lenses.md](references/platform_lenses.md), [references/review_checklist.md](references/review_checklist.md), [references/comment_templates.md](references/comment_templates.md), and 19 unit/integration tests in [tests/test_cr.py](tests/test_cr.py).
