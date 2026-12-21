# Changelog — `pr-code-review`

## `Unreleased`

- **Multi-Agent Compatibility (Gemini Default + Claude Code / Codex CLI):**
  - Updated `resolve_process_task_root()` and `resolve_review_chrome_profile_dir()` in [`scripts/env_paths.py`](scripts/env_paths.py) to keep Gemini (`~/.gemini/...`) as default while supporting `CR_BROWSER_PROFILE_DIR`, `config/local.json -> browser_profile_dir`, Claude Code (`~/.claude/skills/`, `CLAUDE_CONFIG_DIR`), Codex CLI (`~/.codex/skills/`, `CODEX_HOME`), and `.agents/skills/` fallbacks.
  - Added `.codex/` to `BLACKLIST_PREFIXES` in [`scripts/worktree_verify.py`](scripts/worktree_verify.py) and expanded instruction-file discovery (`AGENTS.override.md`, `.claude/CLAUDE.md`, `GEMINI.md`, `.gemini/GEMINI.md`) in [`scripts/repo_resolver.py`](scripts/repo_resolver.py) and [`scripts/clickup_bridge.py`](scripts/clickup_bridge.py).
  - Replaced Antigravity-only tool directives in [`SKILL.md`](SKILL.md) and `references/*.md` with agent-agnostic workflow phrasing, and documented Gemini (default), Claude Code, and Codex CLI installation in [`README.md`](README.md).
  - Removed all remaining personal, author-handle, timezone-specific, and client/project strings across `LICENSE`, `README.md`, `references/`, `scripts/clickup_bridge.py`, and `tests/test_cr.py` (making status-exempt markers 100% config/env-driven).
  - Renamed draft templates in `resources/templates/` to platform-agnostic names (`pr_review.md`, `pr_re_review.md`, `pr_approved.md`, `tracker_review_status.md`, `tracker_merged.md`, `tracker_pm_et.md`) with legacy-name fallback in `render_resource_template()`.
- **Multi-Stack Rule Packs, Quality Gates & Dependency Audit Expansion (`scripts/repo_resolver.py`, `scripts/worktree_verify.py`, `resources/rule_packs/*.json`, `references/platform_lenses.md`):**
  - Expanded `detect_repo_stack()` to cover Svelte/SvelteKit, Astro, Angular, Rust, Java/Kotlin, .NET/C#, Ruby/Rails, Mobile (React Native/Expo, Flutter/Dart, iOS/Swift), and Containers/CI alongside existing web, CMS, Python, Go, and IaC stacks.
  - Added 7 built-in rule packs (`python_backend.json`, `go_backend.json`, `rust_systems.json`, `jvm_and_dotnet.json`, `ruby_rails.json`, `mobile_apps.json`, `containers_ci.json`) and broadened `stack_match` in `frontend_web`, `seo_geo`, `backend_api`, `security_backend`, and `database_migrations`.
  - Extended `discover_quality_commands()` (`pytest`/`mypy`, `go vet`/`go test`, `cargo check`/`test`, `ruby -c`/`rubocop`/`rspec`, `dart`/`flutter`, `gradlew`/`mvn`, `dotnet`) and `run_dependency_audit()` (`Cargo.lock`, `Gemfile.lock`, `requirements.txt` via `cargo-audit`/`bundle-audit`/`pip-audit`).
- **Provider & Tracker Decoupling (GitLab + ClickUp Defaults; GitHub, Bitbucket & Standalone Mode):**
  - Added [`scripts/pr_clients.py`](scripts/pr_clients.py) (`GitHubClient`, `BitbucketClient`, `build_pr_client()`) and `pr-inspect` / `pr-comment` / `pr-approve-merge` / `verify-merge` + `ship --channel auto|pr|tracker|both|none` (keeping `gitlab-*` and `clickup-*` as defaults/aliases).
  - Added `resolve_review_artifacts_dir()` (`.cr/pr_<IID>/` fallback when no `tasks/<TASK_ID>/` exists), `extract_issue_id()` (ClickUp default with Jira/Linear/GitHub fallback), `scaffold_standalone_draft()`, and `cr.py draft` so reviews, probes, `findings.md`, and drafts work 100% without ClickUp or `task-sync-tool`.
- **Standalone Checklist & Cross-File Doc Sync:**
  - Added [`CODE_VERIFICATION_CHECKLIST.md`](CODE_VERIFICATION_CHECKLIST.md) summarizing risk tiers, engineering pillars, `CRITICAL` security gates, stack checks, and re-review rules for developers.
  - Synced [`AGENTS.md`](AGENTS.md), [`README.md`](README.md), [`SKILL.md`](SKILL.md), [`skill.json`](skill.json), [`references/comment_templates.md`](references/comment_templates.md), and [`resources/README.md`](resources/README.md) with multi-provider branch safety, standalone `.cr/` draft flows, and the new checklist.
- **Provider-Agnostic Module Names & CLI Commands:**
  - Renamed `scripts/gitlab_cdp.py` → [`scripts/pr_cdp.py`](scripts/pr_cdp.py) and `scripts/clickup_bridge.py` → [`scripts/tracker_bridge.py`](scripts/tracker_bridge.py) (adding `sync_tracker_task`, `inspect_tracker_task`, `validate_tracker_draft`, and `post_tracker_update` aliases in `tracker_bridge.py`).
  - Added provider-agnostic primary CLI commands (`pr-login`, `pr-sync-chrome`, `tracker-status`, `tracker-draft`, `tracker-post`) in [`scripts/cr.py`](scripts/cr.py) while retaining `gitlab-*` and `clickup-*` as backward-compatible aliases; synced imports, tests, manifest, and docs.

## `v2.6.1` — `2026-12-16`

- **Async Performance, Event-Loop & Production Safety Scanner ([scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/worktree_verify.py](scripts/worktree_verify.py)):**
  - Added `scan_async_and_perf_risks()` (wired into both `scan_diff_risks()` and `run_repo_audit()`) detecting `SEQUENTIAL_AWAIT_WATERFALL`, `ASYNC_FOREACH_UNHANDLED`, `UNBOUNDED_PROMISE_ALL`, `EVENT_LOOP_BLOCKING_SYNC` (sync crypto/compression/FS outside handler paths), `EXTERNAL_IO_IN_DB_TX`, `REDOS_NESTED_QUANTIFIER`, `PYTHON_MUTABLE_DEFAULT_ARG`, `USE_EFFECT_FETCH_NO_ABORT`, and `UNBOUNDED_IN_MEMORY_CACHE`.
- **Expanded Built-in Rule Packs & Adversarial Probes (`resources/rule_packs/*.json`, [resources/data/adversarial_probes.json](resources/data/adversarial_probes.json)):**
  - Added `PG_INDEX_WITHOUT_CONCURRENTLY` ([`database_migrations.json`](resources/rule_packs/database_migrations.json)), `AXIOS_OR_HTTPX_MISSING_TIMEOUT` and `ORM_UNBOUNDED_FIND_MANY` ([`backend_api.json`](resources/rule_packs/backend_api.json)), and `HEAVY_BARREL_IMPORT` ([`frontend_web.json`](resources/rule_packs/frontend_web.json)).
  - Added `async_concurrency_and_perf` adversarial probe suite (`priority: 45`) and updated [`references/review_checklist.md`](references/review_checklist.md) §0 with async concurrency, DB index/tx lock, and zero-log external profiling guidance (`perf_hooks`/`monitorEventLoopDelay`, `pyinstrument`/`loop.slow_callback_duration`, `vitest bench`/`pytest-benchmark`).
- **Tests ([tests/test_cr.py](tests/test_cr.py)):**
  - Added `TestV261AsyncAndPerfHardening` covering positive detections and non-false-positive controls for all new rules, rule packs, probes, and `run_repo_audit()` integration.
- **Hardening, Portability & Rule Precision Fixes ([scripts/*.py](scripts/cr.py), `resources/rule_packs/*.json`, [.github/workflows/ci.yml](.github/workflows/ci.yml)):**
  - Removed remaining internal agency/client strings from [`clickup_bridge.py`](scripts/clickup_bridge.py) (configurable via `extra_pre_dev_statuses` / `mr_dedicate_markers`), fixed `validate_clickup_draft()` 5-part path `IndexError`, and supported both `CR_WORKSPACES_ROOTS`/`CR_WORKSPACES_ROOT` and `CR_DEFAULT_GITLAB_URL`/`CR_GITLAB_URL` aliases in [`env_paths.py`](scripts/env_paths.py).
  - Fixed [`findings.py`](scripts/findings.py) so carry-forward open `Nice-to-fix`/`Spec Gap` findings never block `APPROVED`, DB URI `SECRET_MASK_RES` requires `:` before password masking, and `render_gitlab_markdown()` emits non-`N/A` `Runtime:` on `REQUEST CHANGES`.
  - Hardened [`gitlab_cdp.py`](scripts/gitlab_cdp.py) with an overall deadline in `RawCDPSession.call()`, cross-platform `ps`/PowerShell profile ownership checks and `taskkill` on Windows, and selective `POST /approve` error handling (`409` fails fast while tolerating GitLab Free `404`/`405`).
  - Added paren-balanced `lookahead_lines` + `absent_pattern` support in [`diff_risk_audit.py`](scripts/diff_risk_audit.py) for multi-line `FETCH_MISSING_ABORT_SIGNAL` / `AXIOS_OR_HTTPX_MISSING_TIMEOUT`, tightened `CORS_WILDCARD_ORIGIN`, `TLS_VERIFY_DISABLED`, and `PHP_JSON_ENCODE_NO_HEX_TAG`, and added cross-OS GitHub Actions CI.

## `v2.6.0` — `2026-12-15`

- **Whole-Repo & Path-Scoped Security Audit (`scripts/cr.py`, `scripts/worktree_verify.py`):**
  - Added `cr.py audit` (`run_repo_audit`) supporting `--repo`, `--paths`, `--critical-paths`, `--run-gates`, `--dep-audit`, `--task`, and `--json` without requiring an MR/PR URL.
  - Added `_suggest_audit_slices()` to partition large codebases into parallel subagent review slices (`auth_session`, `payments_ledger`, `storage_media`, `injection_sanitizers_workers`, `frontend_boundaries`, `iac_edge_headers`), and auto-resolves `.nvmrc` Node binaries (`resolve_node_bin_dir`) + safe `test_env_files` during targeted gate runs.
- **Dependency Supply-Chain CVE Gate (`scripts/worktree_verify.py`):**
  - Added `run_dependency_audit()` parsing `pnpm`, `npm`, `yarn`, and `composer` JSON audit outputs with graceful `NOT_RUN`/`SKIPPED` fallbacks on offline or lockfile-free repos.
- **Transitive Import Rule Scanning (`scripts/diff_risk_audit.py`):**
  - Added `scan_transitive_import_rules()` following relative JS/TS and Python imports up to `max_depth=2` for `risk_rule_packs` rules declaring `"transitive_imports": true`, catching non-auth worker/cron leaks across helper modules.
- **Expanded Built-in Rule Packs, Portable Probes & Runtime Proof Guidance (`resources/rule_packs/*.json`, `resources/data/adversarial_probes.json`, `references/review_checklist.md`, `SKILL.md`):**
  - Added `UNTRUSTED_HOST_HEADER_FETCH`, `TELEMETRY_SEND_DEFAULT_PII`, and `IAM_ROLE_ESCALATION_SURFACE` rules.
  - Generalized `adversarial_probes.json` hints for portability, added password-reset session revocation, upload post-confirm overwrite TOCTOU, untrusted `Host` header SSRF, and CSS comment escape probes, and introduced `supply_chain_and_telemetry`.
  - Documented Gate 6, §2c Multi-Slice Fan-Out workflow, and the mandatory Parser/Sanitizer/Framework Runtime Proof Rule in [`references/review_checklist.md`](references/review_checklist.md).

## `v2.5.1` — `2026-12-15`

- **Duplicate-Helper Reuse Radar ([scripts/context_radar.py](scripts/context_radar.py), [scripts/cr.py](scripts/cr.py)):**
  - Added `_extract_added_helper_defs()` and `_git_grep_duplicate_helpers()` (`potential_duplicate_helpers`) to cross-check newly defined non-trivial functions/helpers against existing shared utility paths (`utils/`, `helpers/`, `shared/`, `common/`, `lib/`, `core/`, `support/`) on `base_ref`, surfaced under `Reviewer Radar`.
- **Diff Category Breakdown & Missing-Test Signal ([scripts/worktree_verify.py](scripts/worktree_verify.py), [scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/cr.py](scripts/cr.py)):**
  - Expanded `_is_test_file()` and `is_ignored_path()` to recognize Go/Rust/Python `*_test.<ext>` files.
  - Added `classify_diff_file()` and `diff.breakdown` (`logic`, `test`, `config`, `docs_style`, `generated`) plus non-blocking `WARN: NO_TEST_DELTA_ON_LOGIC_CHANGE` when `>=50` logic lines change with zero test-file changes in a repo that already has tests.
- **ORM Raw-SQL Escape Hatches, Python Async-Blocking & Wildcard CORS ([scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [resources/rule_packs/security_backend.json](resources/rule_packs/security_backend.json)):**
  - Added `scan_orm_and_async_risks()` flagging interpolated Prisma `$queryRawUnsafe`/`$executeRawUnsafe`, Laravel `DB::raw`/`select`, SQLAlchemy `text(f"...")`, Django `.extra()`/`RawSQL()`, and EF Core `FromSqlRaw($"...")` as `CRITICAL` (`ORM_RAW_SQL_INTERPOLATION`), plus synchronous `requests.*`/`time.sleep`/`urlopen` inside Python `async def` as `WARN` (`ASYNC_BLOCKING_IO_PYTHON`).
  - Expanded `CORS_WILDCARD_ORIGIN` in [`security_backend.json`](resources/rule_packs/security_backend.json) to cover FastAPI `allow_origins=["*"]` and Django `CORS_ALLOW_ALL_ORIGINS = True`.
- **Runtime Hygiene & Verify-RED Guidance ([references/review_checklist.md](references/review_checklist.md)):**
  - Added concise checks for bounded module-level caches/queues, TOCTOU across `await`/I/O, no-op polling writes, derived-state `useEffect`, complete external mocks, and ephemeral `Verify-RED` repro tests for complex `MEDIUM`/`CRITICAL` logic or AuthZ bugs.

## `v2.5.0` — `2026-12-15`

- **Execution Safety & Sandboxed Gate Environment ([scripts/worktree_verify.py](scripts/worktree_verify.py), [scripts/cr.py](scripts/cr.py), [scripts/findings.py](scripts/findings.py), [SKILL.md](SKILL.md)):**
  - Re-ordered `run_worktree_verification()` to run read-only static diff risk & context radar scans *before* creating a worktree, installing dependencies, or executing quality gates.
  - Added `build_sanitized_gate_env()` (explicit env allowlist stripping host tokens/secrets), `execution_trust_mode` (`"balanced"` default for internal repos pausing on added `preinstall`/`postinstall` scripts vs `"strict"` pausing on any manifest/build/CI config edit with `--ignore-scripts`), and `--static-only` / `--allow-untrusted-scripts` CLI flags.
- **Prompt Injection & Trojan Source Defense ([scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/cr.py](scripts/cr.py), [SKILL.md](SKILL.md), [references/review_checklist.md](references/review_checklist.md)):**
  - Added Hard-Gate #5 in [`SKILL.md`](SKILL.md) treating MR diffs, commits, comments, and ClickUp text strictly as untrusted data.
  - Added `scan_prompt_injection_lines()` (scanning comments and Markdown without honoring suppress tokens) and `scan_prompt_injection_text()` (scanning MR titles, descriptions, notes, commits, and ClickUp comments) for prompt-override directives and `BIDI_TROJAN_SOURCE` Unicode overrides.

## `v2.4.1` — `2026-12-15`

- **SEO & GEO Discoverability Coverage ([resources/rule_packs/seo_geo.json](resources/rule_packs/seo_geo.json), [resources/data/adversarial_probes.json](resources/data/adversarial_probes.json), [scripts/findings.py](scripts/findings.py), [references/review_checklist.md](references/review_checklist.md)):**
  - Added built-in `seo_geo` rule pack auto-loaded for web/CMS stacks (`Shopify OS 2.0`, `Magento 2 / Adobe Commerce`, `BigCommerce Stencil`, `Next.js / React`, `Vue / Nuxt`, `React`, `Node / TypeScript`, `Laravel / PHP`, `PHP`), covering `noindex`, `Disallow: /`, AI crawler directives, relative/empty `canonical`, missing `<img>` `alt`, lazy-loaded LCP hero images, `http://schema.org` JSON-LD contexts, underscore `hreflang` locales, and client-only SEO/JSON-LD DOM mutation.
  - Added `seo_and_geo_discoverability` adversarial probe suite (`priority: 55`), registered `"seo-geo"` in `CATEGORIES`, and added Technical SEO + GEO review criteria to [`references/review_checklist.md`](references/review_checklist.md).

## `v2.4.0` — `2026-12-15`

- **Deterministic Risk-Tier Escalation & Hard-Blocked `CRITICAL` Gate ([scripts/findings.py](scripts/findings.py), [scripts/worktree_verify.py](scripts/worktree_verify.py), [scripts/cr.py](scripts/cr.py), [resources/templates/findings.md](resources/templates/findings.md)):**
  - Added `classify_risk_surfaces()` (`LOW` | `MEDIUM` | `CRITICAL`) detecting auth/session, payments/money, storage/uploads, DB migrations, IaC/edge/headers, HTML sanitizers, rate-limit/crypto, workers/cron, supply-chain, and `critical_path_patterns`.
  - Enforced `[CRITICAL_GATE_BLOCKED]` across `gitlab-comment`, `clickup-post`, and `ship` when a `CRITICAL` probe receipt exists without `--findings`, and blocked `APPROVED` in `validate_findings()` unless `Risk Tier: CRITICAL` and concrete `Security Probes:` results are recorded.
- **Negative-Diff, Test-Integrity, Supply-Chain & Strict Security Scanners ([scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/worktree_verify.py](scripts/worktree_verify.py), `resources/rule_packs/`):**
  - Added `extract_diff_hunks()`, `scan_removed_controls()` (catches deleted auth guards, HMAC/signature checks, cookie/input flags, and DB locks), `scan_test_integrity()` (catches added `.skip`/`.only` and removed `401`/`403`/`404` assertions), `scan_dependency_manifests()` (catches lifecycle scripts and unpinned dependencies), and synced `SQL_RAW_INTERPOLATION` with `process-task`.
  - Added built-in `security_backend.json`, `iac_and_edge.json`, and `database_migrations.json` rule packs; expanded `SECRET_LINE_RE` / `SECRET_MASK_RES` (AWS keys, credentialed DB URIs, secret assignments) and fixed `.env*.example` filename matching.
- **Per-Repo Policy Loader, Targeted Security Gates & Adversarial Probes ([scripts/env_paths.py](scripts/env_paths.py), [scripts/repo_resolver.py](scripts/repo_resolver.py), [resources/data/adversarial_probes.json](resources/data/adversarial_probes.json)):**
  - Added `.cr.json` / `tasks/review-policy.json` resolution (`security_profile`, `critical_path_patterns`, `targeted_gates`, `prefer_targeted_tests`, safe `test_env_files`, `gate_env_overrides`, and `risk_rule_packs`) plus `"IaC / Edge"` stack detection.
  - Fixed `select_adversarial_probes()` (`content_hints OR path_hints` with priority ordering) and expanded `adversarial_probes.json` with 7 security/infra probe suites plus `CRITICAL` walkthrough in [`references/review_checklist.md`](references/review_checklist.md).

## `v2.3.0` — `2026-12-11`

- **Canonical Findings SSOT & Finding Lifecycle ([scripts/findings.py](scripts/findings.py), [scripts/clickup_bridge.py](scripts/clickup_bridge.py), [scripts/cr.py](scripts/cr.py)):**
  - Added `mr<IID>_r<N>.findings.md` (`clickup-draft --kind findings`) as Single Source of Truth per review round with stable `F1..Fn` IDs, mandatory root-cause tags (`dev-bug`, `spec-gap`, `guardrail-gap`), generic category taxonomy, and lifecycle statuses (`open`, `resolved`, `regressed`, `waived`, `deferred`).
  - Enforced `--findings` sync validation across `gitlab-comment --dry-run`, `clickup-post --dry-run`, and `ship --dry-run` (verdict-first Line 1, open Must Fix coverage, no unknown IDs, carry-forward `Not run` gates, deferred follow-up ledger requiring `APPROVED WITH FOLLOW-UPS`).
  - Added channel de-duplication for `Both` (`clickup_max_lines` warning budget + compact ClickUp summary linking to full GitLab MR note) and single `comment_language` per round.
- **Severity Calibration, Out-of-Band Spec Gaps & Runtime Gate ([SKILL.md](SKILL.md), [references/review_checklist.md](references/review_checklist.md), [references/comment_templates.md](references/comment_templates.md)):**
  - Replaced category-based Must Fix triggers with the criteria-based **Merge-Blocking Test** (soft cap 5 Must Fix items, max 4 lines per finding).
  - Separated `Spec Gap` out-of-band by default (`Spec Gap / Follow-up`), added 3-bucket `## Verification` matrix (`Ran & passed`, `Ran & failed`, `Not run`), UI-affecting detection (`ui_affecting` + `Runtime: VERIFIED | NOT VERIFIED` on line 2), and recurring-category radar (`Recurring Cat`) across recent MRs.
- **Delegated Merge Verify, Config-Driven Diff Risks & Secret Masking ([scripts/gitlab_cdp.py](scripts/gitlab_cdp.py), [scripts/diff_risk_audit.py](scripts/diff_risk_audit.py), [scripts/worktree_verify.py](scripts/worktree_verify.py), [config/local.example.json](config/local.example.json)):**
  - Added `cr.py verify-merge --expect-sha` to confirm merged commit / parent chain SHA and source branch preservation when merges are delegated.
  - Added generic config-driven `WARN` rules (`generated_artifact_patterns`, `production_origins`, `risk_rule_packs`, placeholder/fake-data/TODO detection, and `File Scope` drift detection).
  - Added `resources/` (`rule_packs/*.json` auto-loaded by `Detected Stack`, SSOT `templates/*.md` loaded by `findings.py` / `clickup_bridge.py`, and `data/adversarial_probes.json` surfaced in `cr.py review`).
  - Masked token-like strings across CLI output, gate tails, error messages, and `.probes/*.json` receipts.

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
