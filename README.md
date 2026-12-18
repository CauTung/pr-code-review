# pr-code-review

Portable, stack-agnostic Senior Tech Lead PR/MR code review & merge skill powered by [`scripts/cr.py`](scripts/cr.py) (supports Linux, macOS, and Windows).

## Requirements

- **Python `>= 3.10`** (standard library only; no third-party `pip` dependencies)
- **Chrome / Chromium** *(optional, for headless raw CDP GitLab automation when no API token is configured)*
- Auto-resolves `.nvmrc` / `.node-version` / `engines.node` and `pnpm-workspace.yaml` / `workspaces` monorepo dependencies in isolated detached worktrees.

## Install on Any Machine

1. Clone the repository:
   ```bash
   git clone git@github.com:CauTung/pr-code-review.git
   ```
2. Link or register the skill directory for your agent:
   - **Gemini / Antigravity *(Default)***:
     - **Linux / macOS**: `ln -s <path-to-repo>/pr-code-review ~/.gemini/config/skills/pr-code-review`
     - **Windows (PowerShell)**: `New-Item -ItemType SymbolicLink -Path "$env:USERPROFILE\.gemini\config\skills\pr-code-review" -Target "<path-to-repo>\pr-code-review"`
   - **Claude Code**: `ln -s <path-to-repo>/pr-code-review ~/.claude/skills/pr-code-review` *(or project-local `.claude/skills/pr-code-review`)*
   - **OpenAI Codex CLI**: `ln -s <path-to-repo>/pr-code-review ~/.codex/skills/pr-code-review` *(or `~/.agents/skills/pr-code-review`)*
   - **Declarative workspace discovery**: Register its path in `.agents/skills.json`.

## Machine Config & Auth (1-Time Setup)

1. *(Optional)* Copy `config/local.example.json` to gitignored `config/local.json` (or set `CR_WORKSPACES_ROOTS` / `CR_WORKSPACES_ROOT`, `TASK_SYNC_ROOT`, `CR_CREDENTIALS_DIR`, `CR_BROWSER_PROFILE_DIR`, `CR_DEFAULT_GITLAB_URL` / `CR_GITLAB_URL`), and optionally add `.cr.json` or `tasks/review-policy.json` in a repository/workspace for strict security profiles and targeted gates. Dedicated CDP Chrome profiles default to `~/.gemini/browser-profiles/pr-code-review` (or `~/.config/pr-code-review/browser-profile` when running under Claude/Codex without `~/.gemini`).
2. Authenticate GitLab once via Chrome sync or dedicated Chromium profile:
   ```bash
   python3 scripts/cr.py gitlab-sync-chrome
   python3 scripts/cr.py gitlab-login --url https://gitlab.com
   ```
   *(Note: `gitlab-sync-chrome` works best on Linux; on Windows App-Bound Encryption or macOS Keychain-encrypted profiles, prefer `gitlab-login` or `GITLAB_TOKEN`.)*

Inline suppression: append `// cr-ignore` or `# cr-ignore` (also honors `pt-ignore`, `nosec`, `noqa`) to waive an intentional non-security line rule; prompt-injection and Bidi Trojan Source checks never honor suppress tokens.

## Quick CLI Usage

```bash
# 1-shot MR/PR intake, parallel detached-worktree checks, risk & cross-feature radar
python3 scripts/cr.py review <MR_OR_PR_URL> [--since-sha PREV_SHA] [--static-only] [--allow-untrusted-scripts]

# Token-budgeted diff (full MR or incremental round-N delta)
python3 scripts/cr.py diff <MR_OR_PR_URL> [--since-sha PREV_SHA] [--no-fetch]

# Post-approval merge (preserves source branch by default) + optional GitLab/ClickUp update
python3 scripts/cr.py ship <MR_URL> --channel <auto|gitlab|clickup|both|none> [--findings FILE] --expect-sha <SHA> [--dry-run]

# Verify delegated/dev-executed merge SHA and source branch preservation
python3 scripts/cr.py verify-merge <MR_URL> --expect-sha <SHA>
```

## Repository Structure

- [`SKILL.md`](SKILL.md) — Core review workflow, hard gates, and CLI reference
- [`skill.json`](skill.json) — Skill manifest and tool definitions
- [`AGENTS.md`](AGENTS.md) — Contributor guidelines, invariants, and verification commands
- [`CHANGELOG.md`](CHANGELOG.md) — Release history
- [`LICENSE`](LICENSE) — MIT License
- [`config/local.example.json`](config/local.example.json) — Template for optional local overrides (`config/local.json`)
- `references/` — [`platform_lenses.md`](references/platform_lenses.md), [`review_checklist.md`](references/review_checklist.md), [`comment_templates.md`](references/comment_templates.md)
- `resources/` — [`README.md`](resources/README.md), `rule_packs/*.json`, `templates/*.md`, `data/adversarial_probes.json`
- `scripts/` — `cr.py`, `findings.py`, `env_paths.py`, `repo_resolver.py`, `context_radar.py`, `diff_risk_audit.py`, `worktree_verify.py`, `gitlab_cdp.py`, `clickup_bridge.py`
- `tests/` — [`test_cr.py`](tests/test_cr.py) unit & integration suite

## Run Unit Tests

```bash
python3 -m py_compile scripts/*.py
python3 -m unittest discover -v -s tests
```
