# AGENTS.md — Contributor & AI Maintainer Guide (`pr-code-review`)

> **Scope Notice:** This file governs modifications to the **`pr-code-review` skill repository** itself.

---

## 1. Repository Map

- [SKILL.md](SKILL.md): Main AI agent workflow and Senior Tech Lead review gates.
- [skill.json](skill.json): Skill manifest, runtime requirements, and CLI tool index.
- [README.md](README.md): Installation, multi-agent setup, provider authentication, and quick CLI usage.
- [CODE_VERIFICATION_CHECKLIST.md](CODE_VERIFICATION_CHECKLIST.md): Standalone developer-facing summary checklist for pre-PR self-verification and peer code review.
- [CHANGELOG.md](CHANGELOG.md): Release and feature history.
- [config/local.example.json](config/local.example.json): Template for machine-local overrides (copy to gitignored `config/local.json`).
- `references/`: [platform_lenses.md](references/platform_lenses.md), [review_checklist.md](references/review_checklist.md), and [comment_templates.md](references/comment_templates.md).
- `resources/`: [README.md](resources/README.md), stack `rule_packs/*.json`, SSOT `templates/*.md`, and `data/adversarial_probes.json`.
- `scripts/`: Core CLI & modules ([cr.py](scripts/cr.py), [findings.py](scripts/findings.py), [env_paths.py](scripts/env_paths.py), [repo_resolver.py](scripts/repo_resolver.py), [context_radar.py](scripts/context_radar.py), [diff_risk_audit.py](scripts/diff_risk_audit.py), [worktree_verify.py](scripts/worktree_verify.py), [pr_cdp.py](scripts/pr_cdp.py), [pr_clients.py](scripts/pr_clients.py), [tracker_bridge.py](scripts/tracker_bridge.py)).
- [tests/test_cr.py](tests/test_cr.py): Unit and integration test suite.

---

## 2. Mandatory Invariants

1. **Zero Hardcoded Machine / Agency / Project Strings:** Never commit user-specific paths, static credentials, internal agency identifiers, or client project strings anywhere in the repository (`test_zero_hardcoded_machine_or_project_strings` enforces this). Use relative Markdown links (`./...` or relative paths).
2. **Stdlib-Only Core Scripts:** Keep all Python scripts in `scripts/` compatible with Python 3.10+ standard library only (Chrome/Chromium is optional for headless raw CDP GitLab automation).
3. **Merge & Branch Safety Defaults:** Preserve `--expect-sha` locking and explicit source branch preservation across all providers (`remove_source_branch=false` / `should_remove_source_branch=false` on GitLab, `close_source_branch=false` on Bitbucket, and non-destructive merge on GitHub) unless explicitly requested otherwise.
4. **Cross-File Sync:** When adding, renaming, or removing CLI subcommands, modules, or references, update [AGENTS.md](AGENTS.md), [README.md](README.md), [SKILL.md](SKILL.md), [skill.json](skill.json), [CHANGELOG.md](CHANGELOG.md), and [CODE_VERIFICATION_CHECKLIST.md](CODE_VERIFICATION_CHECKLIST.md) (when review criteria or stack checks change).

---

## 3. Verification Commands

Run syntax compilation and the full test suite before committing any change:

```bash
python3 -m py_compile scripts/*.py
python3 -m unittest discover -v -s tests
```

All tests in [tests/test_cr.py](tests/test_cr.py) must pass without skipped assertions.

---

## 4. Git & Release Hygiene

- **Default branch:** `main`.
- **Commit style:** Use Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`).
- **Never commit:** `config/local.json`, `__pycache__/`, `*.pyc`, `.browser/`, `.cr/`, `.env`, `.env.*`, `tasks/`, `.gemini/`, `.claude/`, `.codex/`, `.ai/`, or `scratch/`.
