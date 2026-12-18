# Universal Platform-Native & Existing-Codebase Lenses (`references/platform_lenses.md`)

Always apply **Section 0** regardless of tech stack (works for any platform — current or future: Mobile, Odoo, WooCommerce, SFCC, Go/Rust, JVM/.NET, Ruby, IaC, Containers/CI, AI pipelines, etc.). Only read a **Common Stack Quick-Ref (Sections 1–8)** if it matches `Detected Stack:` from `cr.py`.

---

## 0. Universal Platform-Native & Existing-Codebase Mindset (ANY Stack)

1. **Native OOTB Capability Check (Verify Before Approving Custom Code)**:
   - Before accepting custom JS/CSS/backend workarounds, ask: *"Does the platform, framework, CMS, or base theme already support this out-of-the-box?"* (native config/Admin toggle, built-in API/hook, native HTML/CSS primitive, official SDK method).
   - Check the repository's installed vendor/framework source or official docs when uncertain — never approve 200 lines of fragile custom code for a 2-line native platform feature.
2. **Sanctioned Extension Points (Never Hack Core/Vendor)**:
   - Verify the PR extends behavior via the platform's official extension mechanism (plugins/interceptors, theme blocks/sections, middleware, hooks, DI, slots) rather than patching core/vendor files or relying on brittle DOM/CSS overrides.
3. **Execution, Rendering & Cache Boundaries**:
   - Check server vs client, build-time vs runtime, and CDN / Full-Page Cache / ISR boundaries: keep secrets and heavy SDKs off client bundles, avoid breaking page-wide caching for per-user state, and lazy-load hidden secondary UI off the critical path.
4. **Data, Schema & Upgrade Longevity**:
   - Enforce the platform's declarative migrations, typed schemas/contracts, editor/lifecycle hooks, and locale/routing/currency APIs so live merchant/user data survives future upgrades and zero-downtime rollbacks.
5. **Existing-Codebase First (Greenfield vs Brownfield Calibration)**:
   - *Reuse Before Inventing*: Audit existing repo helpers, tokens, event bus, and services before allowing new abstractions.
   - *Greenfield*: New modules built from scratch must be 100% data-driven and idiomatic.
   - *Brownfield*: Surgical edits in legacy files should match the local paradigm to keep diffs small, safe, and easy to roll back — never demand unrelated legacy rewrites inside a scoped ticket.

---

## Common Stack Quick-Ref Examples *(Load ONLY the matching `Detected Stack`; for all other stacks apply Section 0 + `AGENTS.md` + official platform docs)*

### 1. Shopify Online Store 2.0
- **OOTB & Server-First Liquid**: Keep initial HTML/prices/variants in Liquid + lightweight progressive Web Components; use native Markets/Localization, Metaobjects/Metafields, `routes.*`, and `pages[handle].url` before hardcoding URLs or building custom JS mirrors.
- **Lazy Fragments (`?section_id=`)**: Keep hidden modals/quick-views off initial DOM and fetch via Section Rendering API on demand.
- **Theme Composition & Editor Lifecycle**: Prefer Theme Blocks (`blocks/`, `{% content_for 'blocks' %}`) over flat numbered settings for repeatable items; verify `"enabled_on"` / `"presets"`, `request.design_mode` placeholders, `shopify:section:*` / `shopify:block:select` cleanup, `| escape` on staff-editable text, and untouched base/vendor theme files.
- **Above-the-Fold LCP & Media Discipline**: Render primary above-the-fold media (Hero slide #1, PLP page-1 first row, PDP image #1) with `loading="eager"` + `fetchpriority="high"` (and `preload: true` on the primary LCP `image_tag`); never eagerly download hidden hover/secondary images (`opacity: 0` inside the viewport — hydrate on hover/focus/tap), defer ambient hero video hydration until after load, and load below-the-fold footer or initially closed modal/drawer CSS asynchronously (`media="print" onload="this.media='all'"` + `<noscript>`).

### 2. Magento 2 / Adobe Commerce
- **Sanctioned DI Extensibility**: Prefer `before`/`after` Plugins over `around`; avoid `<preference>` core overrides and direct `ObjectManager::getInstance()`; inject via `ArgumentInterface` ViewModels rather than bloated Blocks.
- **FPC / Varnish Safety**: NEVER place `cacheable="false"` on shared layout blocks; use CustomerData private sections (`customer-data.js`) for user-specific state.
- **Data & Collections**: Use declarative `db_schema.xml`, Service Contracts / SearchCriteria pagination, and batch queries instead of `$model->load()` in loops.

### 3. BigCommerce Stencil
- **Front-Matter & Native APIs**: Scope template YAML Front-Matter tightly and use `@bigcommerce/stencil-utils` / paginated Storefront GraphQL over DOM scraping; prefer `{{var}}` over raw `{{{var}}}` and preserve `{{{region name="..."}}}` hooks.

### 4. Modern Frontend / Headless (Next.js / React / Vue / TypeScript)
- **Server vs Client Boundary**: Keep secrets, private SDKs, and heavy transforms on server routes/components; minimize `'use client'` boundaries; prefer native Web Platform APIs (see web.dev / `modern-web-guidance` if installed) over new packages; keep cache/revalidation tags synced with mutations.
- **Timezone-Safe Inputs**: Parse and format `datetime-local` / date-range inputs using the app's configured canonical business timezone (e.g. an explicit IANA timezone such as `UTC` or the tenant's business timezone) rather than the browser's local timezone so admin edits match server history tables.

### 5. Backend APIs / Laravel / Python / Databases
- **Queries, Migrations & Boundaries**: Eager-load relations against N+1, index new filter/sort columns, paginate lists, push slow external I/O to queues, use expand-and-contract zero-downtime migrations, centralize AuthZ in framework Policies/Middleware, wrap multi-step writes in transactions, and require idempotency keys on retries/webhooks.
- **Transaction Boundaries & Lock Ordering**: Keep shared counter, telemetry, or external-usage writes outside business transactions (record after commit/rollback) to prevent `40P01` deadlocks, hot-row serialization, lost usage counts on rollback, and Postgres `25P02` aborted-transaction traps (where `try/catch` without `SAVEPOINT` cannot rescue subsequent queries).

### 6. Go / Rust / JVM / .NET / Ruby Systems & APIs
- **Timeouts, Panics & Thread/Executor Safety**: Configure explicit `http.Client`/`http.Server`/`RestTemplate` timeouts, propagate `context.Context` cancellation in Go goroutines, avoid `.unwrap()`/`expect()` or blocking `std::fs`/`sleep` inside Rust async executors, and eliminate C# `async void` or `.Result`/`.Wait()` sync-over-async deadlocks.
- **Input & Deserialization Hygiene**: Never interpolate variables into SQL (`fmt.Sprintf`, `FromSqlRaw`, `where("... #{}")`), avoid unsafe binary/YAML deserialization (`ObjectInputStream`, `BinaryFormatter`, `YAML.load`, `pickle`), and enforce explicit Strong Parameters / DTO allowlists.

### 7. Mobile Apps (Flutter / React Native / iOS / Android)
- **Transport, Storage & WebView Safety**: Store tokens/sessions only in OS Keychain/Keystore (`SecureStore`, `flutter_secure_storage`, `EncryptedSharedPreferences`), enforce HTTPS (no broad `usesCleartextTraffic` / `NSAllowsArbitraryLoads`), and restrict WebView JS/file access on untrusted URLs.
- **Lifecycle & Main-Thread Jank**: Dispose controllers/listeners/streams cleanly (`StreamSubscription`, `TextEditingController`, `useEffect` cleanup) and keep heavy image/JSON decoding off the UI thread.

### 8. Containers, Kubernetes & CI/CD
- **Least Privilege & Reproducibility**: Pin immutable container image tags/digests (no `:latest`), run as non-root `USER`, avoid `privileged: true` and `curl | sh`, and never interpolate untrusted `github.event.*` fields directly inside workflow `run:` scripts.

---

## Config-Driven Diff-Risk Rule Packs (`resources/rule_packs/` & `config/local.json -> review`)

`scripts/diff_risk_audit.py` auto-loads matching built-in stack rule packs from `resources/rule_packs/*.json` by `Detected Stack` (override via `review.builtin_rule_packs`: `"auto"` | list of pack names | `[]`), and merges user rules from `config/local.json -> review` plus optional per-repo/workspace policy (`.cr.json` or `tasks/review-policy.json`):

- `builtin_rule_packs`: `"auto"` (default), explicit pack list (`["shopify_liquid", "frontend_web", "seo_geo", "security_backend"]`), or `[]` to disable.
- `security_profile`: `"standard"` (default) or `"strict"` (treats dependency/supply-chain edits as `CRITICAL`).
- `execution_trust_mode`: `"balanced"` (default for internal repos — scrubs host env, runs normal manifest/config PRs 1-shot without `--ignore-scripts`, and pauses only on added `preinstall`/`postinstall` lifecycle scripts) or `"strict"` (enables `--ignore-scripts` and pauses on any manifest/build/CI config edit).
- `critical_path_patterns`: extra path globs that force `Risk Tier: CRITICAL` and block Fast-Track.
- `targeted_gates` & `prefer_targeted_tests`: `[{name, path_glob, command, cwd?, env?}]` for security suites triggered by matching paths, plus optional `test_env_files` (`.env.test*`/`.env.local*` only) and `gate_env_overrides`.
- `generated_artifact_patterns`: glob list for framework dev-artifact outputs that should not be committed (e.g., `["*dev-types.d.ts", "*/.cache/*"]`).
- `production_origins`: origin URLs (`["https://shop.example.com"]`) flagged when hardcoded in source files instead of using the project's base-URL helper.
- `risk_rule_packs`: list of `{id, pattern, message, path_glob?, severity?}` objects to plug in extra per-stack checks without modifying core scripts:
  ```json
  {
    "id": "UNESCAPED_TEMPLATE_VAR",
    "path_glob": ["*.liquid", "*.twig"],
    "pattern": "\\{\\{\\s*(?:settings|meta|entry)\\.[a-z0-9_.]+\\s*\\}\\}(?!.*\\|\\s*escape)",
    "message": "Staff-editable template variable rendered without escaping.",
    "severity": "WARN"
  }
  ```
