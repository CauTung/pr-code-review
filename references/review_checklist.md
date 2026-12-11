# Lead Code Review Checklist & Triage Matrix (`references/review_checklist.md`)

**Single Source of Truth (Core Engineering Audit)**:
For the 6 core engineering pillars — **Security/AuthZ/XSS/Injection**, **Infinite & Re-render Loops**, **N+1 / $O(n^2)$ Complexity & Unbounded Loads**, **Resource Lifecycle**, **Error Handling/Transactions/Concurrency**, and **Correctness/Edge Cases** — read and apply **`requesting-code-review`** (`SKILL.md` Section 4: *Code Quality & Security Audit Checklist*) directly instead of duplicating it here.

This reference adds **only** the Lead / Reviewer-specific lenses on top of `requesting-code-review`:

---

## 1. Spec, Design vs SOW/SRS & Cross-Feature Sibling Audit
- **Acceptance Criteria (ACs)**: Cross-check every requirement in `00_clickup_ticket.md` and project task/spec docs. Flag missing states, partial flows, or unapproved scope creep (YAGNI).
- **Design vs SOW/SRS Divergence**: Compare UI mockups (Figma) against contract/SOW/SRS requirements. When a contractual capability is omitted from static designs, verify whether optional, backward-compatible configuration (defaulting to the visual design) is required to prevent breaking schema migrations or UAT rework later.
- **Cross-Feature Sibling Audit (Against `origin/<target>`)**: Always inspect sibling modules, global token/layer stylesheets, shared event/API contracts, and parallel entrypoints already merged on `origin/<target>` to catch:
  - Stacking / z-index collisions with existing drawers, modals, or sticky headers.
  - Event payload or contract drift between producer and consumer modules.
  - Secondary entrypoints (quick-add, drawers, lookbooks, batch APIs) bypassing mandatory validation/modals enforced on primary screens.
- **Schema & Migration Parity**: When code reads new DB columns, CMS fields, environment config keys, or JSON schemas, confirm migration/seed definitions and backward-compatible fallbacks are updated in sync.
- **CMS / Admin Editor Lifecycle** *(when applicable)*: Ensure configurable components expose proper schema/preset metadata, handle dynamic mount/reorder/unmount lifecycle events, render clean editor placeholders, and hide empty containers on production storefronts.
- **Locale, Currency, Timezone & URL Precision**: Guard 0-decimal currency formatters (`minimumFractionDigits` + `maximumFractionDigits`), preserve query params across locale/currency/auth redirects, and use framework locale-aware URL builders instead of hardcoded root-relative paths.
- **Timezone Consistency & Role-Based Payload Redaction**: Verify `datetime-local`/ISO parsing and formatting use the canonical business timezone (e.g. `Asia/Ho_Chi_Minh`) rather than the browser's local timezone. When redacting totals or fee breakdowns for a restricted viewer role (e.g. Staff/Partner), verify component fields (`unitPrice`, `lineAmount`, `subtotal`) cannot be used to reverse-engineer hidden fees.

## 2. State-Transition Walkthrough & Cross-Component UI Collisions
Before approving, mentally simulate real user and runtime transitions instead of reading static code in isolation:
- **Interaction Lifecycle**: Open $\to$ Interact $\to$ Close (`Escape` bound on `document` vs scoped to component root, outside click, viewport resize, component unmount/reload while open, and focus restoration when the original trigger becomes hidden).
- **Failure, Latency & Edge States**: Slow/failed secondary fetches (never block primary results behind secondary count calls), autoplay blocked or buffering (keep poster visible until `playing` fires), count mismatch between list & metadata, empty (`0`), single-item (`1`), and orphan/null data states.
- **Input & Breakpoint Modes**: Pointer (`hover: hover and pointer: fine`) vs Touch (`hover: none`), keyboard-only navigation (`:focus-visible` never stripped without replacement), mobile horizontal overflow (`overflow-x: clip` at `320px–375px`), scroll-lock vs sticky headers, `[hidden]` specificity (`:not([hidden])` against `display: grid/flex`), intermediate desktop widths (`750px–1366px`), and `>= 44x44px` mobile touch targets.
- **Opt-In Web Standards & LCP Audits** *(only when triggered — skip on routine PRs to save time/tokens)*: Consult `modern-web-guidance` only if a PR introduces new web platform APIs, modern CSS features, or heavy polyfills/fallbacks; consult `debug-optimize-lcp` only when reviewing LCP/CWV optimization PRs.

## 3. Repository Boundaries, Staging Hygiene & Multi-PR Ordering
- **Core / Vendor Modification Rules**: Enforce all repository-specific boundaries declared in `AGENTS.md` (e.g. insertion-only vendor hooks, delta ledgers, naming prefixes, zero-hardcoding/i18n).
- **Staging Blacklist & Agency Confidentiality**: Confirm `cr.py verify` passed with zero internal folders (`tasks/`, `.gemini/`, `.ai/`, `.claude/`, `.browser/`, `.env*`), zero secrets, and zero internal agency identifiers in client-facing files.
- **Scope Creep & Accidental Commit Audit**: Flag unrelated bundled features, internal estimation/quote docs, and large archive/media binaries (`*.zip`, `*.mov`, `>512KB` non-generated assets) committed by `git add .`.
- **Multi-PR Merge Ordering**: When reviewing multiple MRs/PRs targeting the same integration branch (`cr.py review <URL1> <URL2> ...`), inspect the **Cross-MR File Overlap Matrix** and specify exact merge order (`MR #A` first, then `MR #B`), flagging shared files that must rebase cleanly after `MR #A` merges.

---

## 4. Decision Trade-Off, Root-Cause & Pre-Release Protocol

- **Decision Trade-Off Protocol (Architectural / Performance Forks)**: When an issue has two valid engineering paths (e.g., lazy-fetch vs pre-render impacting LCP/FCP, or schema refactor vs quick patch), **stop before drafting comments**, compare Option A vs Option B with measurable impact (LCP/bundle/DB load, breaking-schema risk, dev effort), and present a clear **`(Recommended)`** choice for the user to confirm.
- **Root-Cause Attribution**: When recurring issues or spec friction appear, explicitly separate: *(a) Dev bug* vs *(b) Spec/Design/Blueprint contradiction* vs *(c) Missing project guardrail/linter* so fixes address the true root cause instead of blaming dev for upstream gaps.
- **Operational Readiness, Idempotency & Test Adequacy**:
  - *Idempotency & Async Races*: Double-clicking submit/cart/checkout actions, replaying webhooks, or rapid tab/filter switching must not duplicate records or let stale responses overwrite newer state.
  - *Live Diagnostics & Safe Rollback*: Failures must be diagnosable from logs/error states without leaking secrets/PII, and schema/data changes must degrade gracefully if rolled back or missing Admin seeds.
  - *Test Coverage & Authenticity Gate*: When the repository already has a test suite and the PR alters business logic or fixes a bug, verify regression/unit tests are added and existing assertions were not weakened. Inspect concurrency/race/pricing/authz test setup to ensure tests do not backdate timestamps, bypass guards, or over-mock away the real failure mode.
  - *Local Test DB & Target-Branch Baseline Attribution*: When the PR changes DB schemas/queries/APIs and a local test DB (e.g. `DATABASE_URL_TEST`) is available, run targeted integration tests against the **test DB only** (never dev/prod). If unrelated tests fail, cross-check `origin/<target>` before attributing failures to the PR.
- **Pre-Release & Operational Notes Extraction**: Collect all non-blocking items required before QA or Go-Live (placeholder media/data to replace, required CMS/Admin/env configs, cutover toggles, post-merge preview checks) into `Pre-release / Deployment Notes` in the Approved comment and `Lưu ý cần theo dõi` on ClickUp.

---

## Severity Classification & ET Escalation Rule

| Category | Criteria | Action |
| :--- | :--- | :--- |
| **Must Fix** | Security/XSS/AuthZ flaw, broken business logic, infinite loop, crash/race condition, layout overflow/z-index collision, broken a11y/focus, missing AC, failing quality gate | **Blocks merge** (`Request Changes`) |
| **Should Fix** | Listener/memory leak, N+1/$O(n^2)$ warning, schema/config drift, missing empty/null fallback, avoidable mobile payload waste | **Fix before merge** unless explicitly waived by Lead |
| **Nice-to-fix** | Dead CSS/unused code, minor i18n extraction, subtle visual/contrast polish | **Non-blocking** |

### Dev Bug vs Spec/Scope Gap (PM Budget Rule)
- **Dev Bug / Regression** (logic bug, specificity override, missing escaping, missed AC already in ticket/spec): **0 extra ET** — resolved within original task estimate.
- **Spec / Design / Contract Gap** (requirement present in SOW/BID but absent from UI design, or cross-task architecture extension): Consult user first; if adding dev budget, draft `comment_pm_et.md` citing **only** the spec/scope delta and **never** dev bug-fix effort.
