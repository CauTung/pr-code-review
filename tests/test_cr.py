#!/usr/bin/env python3
"""
Unit & Integration Tests for `pr-code-review` (`tests/test_cr.py`).
Verifies:
1. Portable `env_paths.py` discovery (sibling `process-task`, workspace roots, env overrides)
2. GitLab (including nested subgroups), GitHub, and Bitbucket URL parsing & git remote normalization
3. Deterministic ClickUp Task ID extraction across URLs, tags, branch names, and commit logs
4. ClickUp draft validation (path rule, multi-OS local-path rejection, placeholder rejection, MR-dedicate guard, Sequence Guard)
5. GitLab `approve_and_merge()`:
   - Explicit pre-merge unchecking of `remove_source_branch=False` when `force_remove_source_branch=True`
   - `should_remove_source_branch=False` + post-merge branch existence confirmation
   - Optional comment handling (file / `--lgtm` / skipped)
6. Live isolated detached-worktree parallel verification + token-budgeted `extract_token_budgeted_diff()` + cleanup
7. Zero machine-specific or project-specific hardcoding across the entire skill
"""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SKILL_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from clickup_bridge import extract_design_and_preview_links, resolve_member_salutation, validate_clickup_draft
from context_radar import scan_context_radar
from cr import compute_multi_mr_overlaps
from diff_risk_audit import scan_added_lines, scan_diff_risks
from env_paths import resolve_forbidden_identity_terms, resolve_process_task_root, resolve_workspaces_roots
from gitlab_cdp import GitLabClient, validate_markdown_draft_file
from repo_resolver import detect_repo_stack, extract_clickup_task_id, normalize_git_remote, parse_pr_url
from worktree_verify import discover_quality_commands, extract_token_budgeted_diff, run_worktree_verification


class TestPortabilityAndEnvPaths(unittest.TestCase):
    def test_sibling_process_task_discovery(self):
        pt = resolve_process_task_root()
        if (SKILL_ROOT.parent / "process-task" / "scripts").is_dir():
            self.assertEqual(pt, (SKILL_ROOT.parent / "process-task").resolve())

    def test_env_workspaces_and_identity_terms(self):
        tmp = Path(tempfile.mkdtemp(prefix="cr-env-"))
        try:
            with patch.dict(
                os.environ,
                {
                    "CR_WORKSPACES_ROOT": str(tmp),
                    "CR_FORBIDDEN_IDENTITY_TERMS": "acme_internal, secret_agency",
                },
            ):
                roots = resolve_workspaces_roots()
                self.assertEqual(roots[0], tmp.resolve())
                terms = resolve_forbidden_identity_terms()
                self.assertIn("acme_internal", terms)
                self.assertIn("secret_agency", terms)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_zero_hardcoded_machine_or_project_strings(self):
        # Verify zero user-specific paths, agency names, chrome binary hardcodes, or project specifics
        forbidden_always = [
            "/home/",
            "wgentech",
            "wgtcore",
            "wgt-dev",
            "jenyktran",
            "jennyktran",
            "jk-phase2",
            "jkt-",
            "jkt_",
            "horizon:guard",
            "made to measure",
            "shop this look",
            "191210062060",
        ]
        checked = 0
        for p in sorted(SKILL_ROOT.rglob("*")):
            if not p.is_file() or any(part in {"__pycache__", ".git", ".browser"} for part in p.parts) or p.name == "test_cr.py":
                continue
            rel = str(p.relative_to(SKILL_ROOT))
            if rel == "config/local.json":
                continue
            checked += 1
            txt_low = p.read_text(encoding="utf-8", errors="ignore").lower()
            for tok in forbidden_always:
                self.assertNotIn(tok, txt_low, f"Forbidden hardcoded string '{tok}' in {rel}")
            # Outside env_paths.py (which lists standard OS fallback conventions), forbid /var/www/, /tmp, or chrome binary hardcodes
            if rel != "scripts/env_paths.py":
                self.assertNotIn("/var/www/", txt_low, f"Hardcoded /var/www/ found in {rel}")
                self.assertNotIn('"/tmp"', txt_low, f"Hardcoded /tmp found in {rel}")
                self.assertNotIn("google-chrome-stable", txt_low, f"Hardcoded google-chrome-stable found in {rel}")
        self.assertGreaterEqual(checked, 9)


class TestRepoResolver(unittest.TestCase):
    def test_parse_gitlab_nested_subgroup_url(self):
        p = parse_pr_url("https://gitlab.example.com/team-a/sub-b/storefront/-/merge_requests/142/diffs")
        self.assertIsNotNone(p)
        assert p is not None
        self.assertEqual(p.provider, "gitlab")
        self.assertEqual(p.host, "gitlab.example.com")
        self.assertEqual(p.project_path, "team-a/sub-b/storefront")
        self.assertEqual(p.iid, 142)
        self.assertEqual(p.web_url, "https://gitlab.example.com/team-a/sub-b/storefront/-/merge_requests/142")

    def test_parse_github_and_bitbucket_urls(self):
        gh = parse_pr_url("https://github.com/acme-org/web-app/pull/88/files")
        self.assertIsNotNone(gh)
        assert gh is not None
        self.assertEqual(gh.provider, "github")
        self.assertEqual(gh.project_path, "acme-org/web-app")
        self.assertEqual(gh.iid, 88)

        bb = parse_pr_url("https://bitbucket.org/workspace-x/m2-commerce/pull-requests/19")
        self.assertIsNotNone(bb)
        assert bb is not None
        self.assertEqual(bb.provider, "bitbucket")
        self.assertEqual(bb.project_path, "workspace-x/m2-commerce")
        self.assertEqual(bb.iid, 19)

    def test_normalize_git_remote(self):
        h1, p1 = normalize_git_remote("git@gitlab.example.com:team-a/sub-b/storefront.git")
        self.assertEqual((h1, p1), ("gitlab.example.com", "team-a/sub-b/storefront"))
        h2, p2 = normalize_git_remote("https://github.com/Acme-Org/Web-App.git")
        self.assertEqual((h2, p2), ("github.com", "acme-org/web-app"))

    def test_extract_clickup_task_id_priority(self):
        tid = extract_clickup_task_id(
            texts=["Implements https://app.clickup.com/t/86eq9xyz1"],
            source_branch="feat/other1234",
        )
        self.assertEqual(tid, "86eq9xyz1")

        tid2 = extract_clickup_task_id(
            texts=["Header navigation refactor"],
            source_branch="feat/header-nav",
            commit_subjects=["#z93r0abc12: add sticky drawer behavior"],
        )
        self.assertEqual(tid2, "z93r0abc12")

        tid3 = extract_clickup_task_id(
            texts=[],
            source_branch="PRJ-86eq7k2m9-cart-drawer",
            commit_subjects=["chore: format"],
        )
        self.assertEqual(tid3, "86eq7k2m9")

        tid_none = extract_clickup_task_id(
            texts=[],
            source_branch="feature/deadbeef",
            commit_subjects=["deadbeef initial commit"],
        )
        self.assertIsNone(tid_none)


class TestGitLabUncheckAndOptionalComment(unittest.TestCase):
    def test_approve_and_merge_explicitly_unchecks_delete_source_branch_and_skips_optional_comment(self):
        parsed = parse_pr_url("https://gitlab.example.com/org/repo/-/merge_requests/77")
        assert parsed is not None
        client = GitLabClient(parsed)
        client.token = "dummy-test-token"

        recorded_calls = []

        @contextmanager
        def noop_session():
            yield client

        def fake_batch(calls):
            recorded_calls.append(("BATCH", [c[1] for c in calls]))
            return [
                (
                    200,
                    {
                        "iid": 77,
                        "web_url": parsed.web_url,
                        "title": "feat: search optimization",
                        "description": "",
                        "state": "opened",
                        "author": {"username": "dev1", "name": "Dev One"},
                        "source_branch": "feat/search-opt",
                        "target_branch": "staging",
                        "sha": "abc1234567890",
                        "has_conflicts": False,
                        "force_remove_source_branch": True,  # Simulated ticked checkbox on MR!
                    },
                ),
                (200, []),
                (200, {"approved": False, "approved_by": []}),
            ]

        def fake_request(method, api_path, payload=None):
            recorded_calls.append((method, api_path, payload))
            if method == "PUT" and api_path.endswith("/merge_requests/77"):
                return 200, {"force_remove_source_branch": False}
            if method == "POST" and api_path.endswith("/approve"):
                return 201, {"approved": True}
            if method == "PUT" and api_path.endswith("/merge"):
                return 200, {"state": "merged", "merge_commit_sha": "deadbeef1234"}
            if method == "GET" and "/repository/branches/" in api_path:
                return 200, {"name": "feat/search-opt"}
            raise AssertionError(f"Unexpected API call: {method} {api_path} {payload}")

        client.session = noop_session  # type: ignore[method-assign]
        client.request_api_batch = fake_batch  # type: ignore[method-assign]
        client.request_api = fake_request  # type: ignore[method-assign]

        # Test with NO comment passed (optional comment skipped)
        res = client.approve_and_merge(
            approved_comment_file=None,
            comment_text=None,
            lgtm=False,
            expect_sha="abc1234",
            delete_source_branch=False,
        )

        self.assertEqual(res["state"], "merged")
        self.assertEqual(res["merge_commit_sha"], "deadbeef1234")
        self.assertTrue(res["source_branch_flag_unchecked"])
        self.assertTrue(res["source_branch_preserved"])
        self.assertTrue(res["source_branch_still_exists"])
        self.assertIsNone(res["comment"])

        # Assert exact call order: uncheck PUT -> approve POST -> merge PUT (should_remove_source_branch=False) -> branch GET
        methods_paths = [(c[0], c[1]) for c in recorded_calls if c[0] != "BATCH"]
        self.assertEqual(
            methods_paths,
            [
                ("PUT", "/api/v4/projects/org%2Frepo/merge_requests/77"),
                ("POST", "/api/v4/projects/org%2Frepo/merge_requests/77/approve"),
                ("PUT", "/api/v4/projects/org%2Frepo/merge_requests/77/merge"),
                ("GET", "/api/v4/projects/org%2Frepo/repository/branches/feat%2Fsearch-opt"),
            ],
        )
        # Verify uncheck payload & merge payload
        self.assertEqual(recorded_calls[1][2], {"remove_source_branch": False})
        self.assertEqual(
            recorded_calls[3][2],
            {"sha": "abc1234567890", "should_remove_source_branch": False},
        )


class TestClickUpAndDraftValidation(unittest.TestCase):
    def test_clickup_draft_validator_enforces_location_paths_and_fields(self):
        tmp = Path(tempfile.mkdtemp(prefix="cr-test-cu-"))
        try:
            changelog_dir = tmp / "tasks" / "86eq7k2m9" / "evidence" / "changelog"
            changelog_dir.mkdir(parents=True)

            good = changelog_dir / "internal_reviewed_merged.md"
            good.write_text(
                "@devuser\n\n"
                "Status update: INTERNAL REVIEWED/MERGED\n\n"
                "Pull Request:\n"
                "- https://gitlab.example.com/org/repo/-/merge_requests/12 (branch `feat/x` -> `staging`, commit `a1b2c3d`, merged without deleting source branch)\n\n"
                "Scope:\n"
                "- Implemented search overlay and keyboard navigation.\n\n"
                "Review focus:\n"
                "- Verified lint, unit tests, and clean merge.\n",
                encoding="utf-8",
            )
            ok, errs = validate_clickup_draft(good, target_status="internal reviewed/merged")
            self.assertTrue(ok, f"Expected valid draft, got errors: {errs}")

            # Reject Windows/macOS/Linux local path leaks
            for leak in (
                "See file:///srv/app/tasks/86eq7k2m9/01.md",
                "See /Users/alice/projects/app/tasks/86eq7k2m9/01.md",
                r"See C:\work\app\tasks\86eq7k2m9\01.md",
            ):
                bad_path = changelog_dir / "bad_local_path.md"
                bad_path.write_text(good.read_text(encoding="utf-8") + "\n" + leak + "\n", encoding="utf-8")
                ok_bad, errs_bad = validate_clickup_draft(bad_path, target_status="internal reviewed/merged")
                self.assertFalse(ok_bad, f"Should reject local path leak: {leak}")
                self.assertTrue(any("local filesystem path" in e.lower() for e in errs_bad))

            ok_seq, _ = validate_clickup_draft(
                good,
                target_status="internal reviewed/merged",
                needs_in_progress_first=True,
            )
            self.assertFalse(ok_seq)

            ok_mr, _ = validate_clickup_draft(
                good,
                target_status="internal reviewed/merged",
                is_mr_dedicate=True,
            )
            self.assertFalse(ok_mr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_gitlab_draft_rejects_unreplaced_placeholders(self):
        tmp = Path(tempfile.mkdtemp(prefix="cr-test-gl-"))
        try:
            f = tmp / "mr10_review.md"
            f.write_text("### Verdict: Request Changes\nOn `<short_sha>` fix `<file_path>`\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_markdown_draft_file(f)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_salutation_lookup_defaults_cleanly(self):
        cfg = {
            "clickup": {
                "member_salutations": {
                    "default_call": "em",
                    "default_self": "anh",
                    "members": {
                        "1": {"name": "Alice Nguyen", "email": "alicen@example.com", "call": "chị", "self": "em"}
                    },
                }
            }
        }
        res = resolve_member_salutation("Alice Nguyen", config=cfg)
        self.assertEqual(res["handle"], "@alicen")
        self.assertEqual(res["call"], "chị")
        self.assertEqual(res["self"], "em")

        unk = resolve_member_salutation("bobdev", config=cfg)
        self.assertEqual(unk["call"], "em")
        self.assertEqual(unk["self"], "anh")


class TestIsolatedWorktreeAndBoundedDiff(unittest.TestCase):
    def test_detached_worktree_verification_diff_and_cleanup(self):
        tmp_repo = Path(tempfile.mkdtemp(prefix="cr-test-repo-"))
        try:
            subprocess.run(["git", "init", "-b", "main"], cwd=tmp_repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "qa.test@example.com"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "config", "user.name", "QA Tester"], cwd=tmp_repo, check=True)

            (tmp_repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "init main"], cwd=tmp_repo, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "feat/multiply"], cwd=tmp_repo, check=True, capture_output=True)
            (tmp_repo / "app.py").write_text(
                "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "app.py"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "#86eq7k2m9: add mul"], cwd=tmp_repo, check=True, capture_output=True)
            feat_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=tmp_repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            subprocess.run(["git", "checkout", "main"], cwd=tmp_repo, check=True, capture_output=True)
            (tmp_repo / "uncommitted.txt").write_text("dirty working tree", encoding="utf-8")

            receipt = run_worktree_verification(
                repo_dir=tmp_repo,
                head_sha=feat_sha,
                base_ref="main",
                iid=7,
            )
            self.assertTrue(receipt["overall_pass"], f"Expected pass, got: {receipt}")
            self.assertTrue(receipt["mergeability"]["clean"])
            self.assertEqual(receipt["diff"]["file_count"], 1)
            self.assertTrue(any(g["name"] == "python:py_compile" and g["passed"] for g in receipt["quality_gates"]))
            # Passing gate output must stay empty to minimize tokens
            self.assertEqual(receipt["quality_gates"][0]["output_tail"], "")

            bounded = extract_token_budgeted_diff(tmp_repo, "main", feat_sha, max_lines=5)
            self.assertIn("truncated", bounded)

            self.assertTrue((tmp_repo / "uncommitted.txt").is_file())
            wt_list = subprocess.run(
                ["git", "worktree", "list"], cwd=tmp_repo, check=True, capture_output=True, text=True
            ).stdout.splitlines()
            self.assertEqual(len(wt_list), 1, f"Expected temporary worktree to be cleaned up, got: {wt_list}")
        finally:
            shutil.rmtree(tmp_repo, ignore_errors=True)


class TestDiffRiskAudit(unittest.TestCase):
    def test_catches_security_infinite_loop_n_plus_one_quadratic_and_respects_ignore(self):
        added = {
            "src/api/orders.js": [
                (10, "const query = `SELECT * FROM orders WHERE id = ${req.params.id}`;"),
                (11, "el.innerHTML = userInput;"),
                (12, "while (true) {"),
                (13, "  processTick();"),
                (14, "}"),
                (15, "for (const a of items) {"),
                (16, "  for (const b of others) {"),
                (17, "    await fetch('/api/item/' + b.id);"),
                (18, "  }"),
                (19, "}"),
                (20, "setInterval(pollStatus, 5000);"),
                (21, "try { risk(); } catch (e) {}"),
                (22, "el.innerHTML = trustedHtml; // cr-ignore"),
            ],
            "tests/orders.spec.js": [
                (1, "el.innerHTML = '<div/>';"),  # test files are skipped
            ],
        }
        res = scan_added_lines(added)
        self.assertFalse(res["passed"])
        self.assertEqual(res["critical_count"], 2)  # SQL_INTERPOLATION + XSS (line 22 ignored)
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("SQL_INTERPOLATION", rules)
        self.assertIn("XSS_OR_CODE_EVAL_SINK", rules)
        self.assertIn("INFINITE_LOOP_RISK", rules)
        self.assertIn("NESTED_LOOP_QUADRATIC", rules)
        self.assertIn("N_PLUS_ONE_IO_IN_LOOP", rules)
        self.assertIn("UNCLEANED_INTERVAL", rules)
        self.assertIn("SWALLOWED_EXCEPTION", rules)
        self.assertIn("SELECT_STAR_QUERY", rules)
        self.assertFalse(any(f["line"] == 22 for f in res["findings"]))

    def test_worktree_verify_fails_on_critical_diff_risk_only_on_added_lines(self):
        tmp_repo = Path(tempfile.mkdtemp(prefix="cr-test-risk-"))
        try:
            subprocess.run(["git", "init", "-b", "main"], cwd=tmp_repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "qa.test@example.com"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "config", "user.name", "QA Tester"], cwd=tmp_repo, check=True)

            # Pre-existing legacy XSS on main should NOT fail new MR touching other lines
            (tmp_repo / "legacy.js").write_text("legacyEl.innerHTML = 'old';\n", encoding="utf-8")
            subprocess.run(["git", "add", "legacy.js"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_repo, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "feat/bad-sec"], cwd=tmp_repo, check=True, capture_output=True)
            (tmp_repo / "handler.py").write_text(
                "def get_user(uid):\n    return f\"SELECT id FROM users WHERE id = {uid}\"\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "handler.py"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "add handler"], cwd=tmp_repo, check=True, capture_output=True)
            bad_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=tmp_repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            receipt = run_worktree_verification(repo_dir=tmp_repo, head_sha=bad_sha, base_ref="main", iid=9)
            self.assertFalse(receipt["overall_pass"])
            self.assertFalse(receipt["diff_risk_scan"]["passed"])
            self.assertEqual(receipt["diff_risk_scan"]["engine"], "process-task/audit_diff_quality.py")
            self.assertEqual(receipt["diff_risk_scan"]["critical_count"], 1)
            self.assertEqual(receipt["diff_risk_scan"]["findings"][0]["rule"], "SQL_INTERPOLATION")
            self.assertFalse(any(f["file"] == "legacy.js" for f in receipt["diff_risk_scan"]["findings"]))

            # Also verify standalone fallback when process-task is absent on another machine
            with patch("diff_risk_audit.resolve_process_task_root", return_value=None):
                fallback_res = scan_diff_risks(tmp_repo, "main", bad_sha)
                self.assertEqual(fallback_res["engine"], "standalone-fallback")
                self.assertFalse(fallback_res["passed"])
                self.assertEqual(fallback_res["critical_count"], 1)
                self.assertEqual(fallback_res["findings"][0]["rule"], "SQL_INTERPOLATION")
        finally:
            shutil.rmtree(tmp_repo, ignore_errors=True)


class TestMultiMrOverlapMatrix(unittest.TestCase):
    def test_detects_overlaps_and_orders_shared_foundation_first(self):
        matrix = compute_multi_mr_overlaps([
            {
                "iid": 55,
                "url": "https://gitlab.example.com/org/repo/-/merge_requests/55",
                "overall_pass": True,
                "files": ["src/features/checkout.js", "src/shared/header.css"],
            },
            {
                "iid": 54,
                "url": "https://gitlab.example.com/org/repo/-/merge_requests/54",
                "overall_pass": True,
                "files": ["package.json", "src/shared/header.css"],
            },
            {
                "iid": 56,
                "url": "https://gitlab.example.com/org/repo/-/merge_requests/56",
                "overall_pass": False,
                "files": ["src/features/footer.js"],
            },
        ])
        self.assertEqual(matrix["overlap_count"], 1)
        self.assertEqual(matrix["overlapping_files"], {"src/shared/header.css": [54, 55]})
        self.assertTrue(matrix["rebase_warning"])
        # MR #54 touches package.json (shared) + passes -> #54 before #55; #56 failed -> last
        self.assertEqual(matrix["recommended_merge_order"], [54, 55, 56])


class TestCompositeParallelGatesAndRadar(unittest.TestCase):
    def test_decomposes_composite_quality_and_passes_base_ref_to_guards(self):
        tmp = Path(tempfile.mkdtemp(prefix="cr-pkg-"))
        try:
            (tmp / "node_modules").mkdir()
            (tmp / "package-lock.json").write_text("{}", encoding="utf-8")
            (tmp / "package.json").write_text(
                '{"scripts": {'
                '"lint": "eslint .", '
                '"format:check": "prettier --check .", '
                '"vendor:guard": "bash scripts/guard.sh", '
                '"quality": "npm run lint && npm run format:check && npm run vendor:guard"'
                "}}",
                encoding="utf-8",
            )
            cmds = discover_quality_commands(tmp, [], base_ref_for_guards="origin/staging")
            names = [c[0] for c in cmds]
            self.assertEqual(names, ["package:lint", "package:format:check", "package:vendor:guard"])
            guard_cmd = dict(cmds)["package:vendor:guard"]
            self.assertIn("BASE_REF='origin/staging'", guard_cmd)
            self.assertIn("-- 'origin/staging'", guard_cmd)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_context_radar_detects_callers_events_css_and_a11y_traps(self):
        tmp_repo = Path(tempfile.mkdtemp(prefix="cr-radar-"))
        try:
            subprocess.run(["git", "init", "-b", "main"], cwd=tmp_repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "qa.test@example.com"], cwd=tmp_repo, check=True)
            subprocess.run(["git", "config", "user.name", "QA Tester"], cwd=tmp_repo, check=True)

            (tmp_repo / "src").mkdir()
            (tmp_repo / "src" / "cart-drawer.js").write_text(
                "document.addEventListener('app:cart:updated', () => {});\nimport './search-modal';\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_repo, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "feat/search"], cwd=tmp_repo, check=True, capture_output=True)
            (tmp_repo / "src" / "search-modal.js").write_text(
                "window.dispatchEvent(new CustomEvent('app:cart:updated', { detail: {} }));\n",
                encoding="utf-8",
            )
            (tmp_repo / "src" / "search-modal.css").write_text(
                ".header { z-index: 100; }\n"
                ".slide[hidden] { display: none; }\n"
                ".slide[data-mode='split'] { display: grid; }\n"
                ".input:focus-visible { outline: none; }\n",
                encoding="utf-8",
            )
            (tmp_repo / "src" / "search-modal.html").write_text(
                '<div aria-hidden="true"><a href="/x">Hidden link</a></div>\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=tmp_repo, check=True)
            subprocess.run(["git", "commit", "-m", "add search"], cwd=tmp_repo, check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=tmp_repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            radar = scan_context_radar(
                tmp_repo,
                "main",
                head_sha,
                ["src/search-modal.js", "src/search-modal.css", "src/search-modal.html"],
            )
            self.assertIn("app:cart:updated", radar["custom_events_touched"])
            self.assertIn("src/cart-drawer.js", radar["sibling_callers_on_target"])
            self.assertIn("src/cart-drawer.js", radar["event_contract_peers_on_target"])
            cats = {h["category"] for h in radar["ui_a11y_hints"]}
            self.assertIn("CSS_Z_INDEX_LAYER", cats)
            self.assertIn("CSS_HIDDEN_SPECIFICITY_TRAP", cats)
            self.assertIn("A11Y_FOCUS_VISIBLE_STRIPPED", cats)
            self.assertIn("A11Y_ARIA_HIDDEN_FOCUSABLE", cats)
        finally:
            shutil.rmtree(tmp_repo, ignore_errors=True)

    def test_extract_figma_and_preview_links(self):
        links = extract_design_and_preview_links(
            "Spec: https://www.figma.com/design/abc123XYZ/Storefront?node-id=1-2 "
            "Preview: https://demo-shop.myshopify.com/?preview_theme_id=99887766"
        )
        self.assertEqual(len(links["figma_urls"]), 1)
        self.assertIn("figma.com/design/abc123XYZ", links["figma_urls"][0])
        self.assertEqual(len(links["preview_urls"]), 1)
        self.assertIn("preview_theme_id=99887766", links["preview_urls"][0])

    def test_detect_repo_stack_across_platforms(self):
        tmp = Path(tempfile.mkdtemp(prefix="cr-stack-"))
        try:
            # 1. Shopify OS 2.0
            s_dir = tmp / "shopify-theme"
            (s_dir / "config").mkdir(parents=True)
            (s_dir / "sections").mkdir()
            (s_dir / "config" / "settings_schema.json").write_text("[]", encoding="utf-8")
            self.assertIn("Shopify OS 2.0", detect_repo_stack(s_dir))

            # 2. Magento 2
            m_dir = tmp / "m2-store"
            (m_dir / "app" / "etc").mkdir(parents=True)
            (m_dir / "app" / "etc" / "di.xml").write_text("<config/>", encoding="utf-8")
            self.assertIn("Magento 2 / Adobe Commerce", detect_repo_stack(m_dir))

            # 3. Next.js + Python monorepo
            n_dir = tmp / "next-py"
            n_dir.mkdir()
            (n_dir / "package.json").write_text('{"dependencies":{"next":"15.0.0"}}', encoding="utf-8")
            (n_dir / "pyproject.toml").write_text("[project]\nname='api'\n", encoding="utf-8")
            stacks = detect_repo_stack(n_dir)
            self.assertIn("Next.js / React", stacks)
            self.assertIn("Python", stacks)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
