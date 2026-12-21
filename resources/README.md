# `pr-code-review` Resources Catalog

Machine-readable rule packs, draft templates, and adversarial probe vectors used by `scripts/` and referenced by `SKILL.md`.

```text
resources/
├── rule_packs/               # Stack-matched rules auto-loaded by diff_risk_audit.py
│   ├── shopify_liquid.json
│   ├── frontend_web.json
│   ├── php_cms.json
│   ├── backend_api.json
│   ├── python_backend.json
│   ├── go_backend.json
│   ├── rust_systems.json
│   ├── jvm_and_dotnet.json
│   ├── ruby_rails.json
│   ├── mobile_apps.json
│   ├── security_backend.json
│   ├── iac_and_edge.json
│   ├── containers_ci.json
│   ├── database_migrations.json
│   └── seo_geo.json
├── templates/                # SSOT draft templates loaded by findings.py & tracker_bridge.py
│   ├── findings.md
│   ├── pr_review.md
│   ├── pr_re_review.md
│   ├── pr_approved.md
│   ├── tracker_review_status.md
│   ├── tracker_merged.md
│   └── tracker_pm_et.md
└── data/
    └── adversarial_probes.json # Bypass/edge-case prompts surfaced on matching risk surfaces
```

- **`rule_packs/*.json`**: Auto-loaded by `Detected Stack` (or selected explicitly / disabled via `config/local.json -> review.builtin_rule_packs`).
- **`templates/*.md`**: Single Source of Truth for `cr.py draft` / `cr.py tracker-draft` (alias: `clickup-draft`) and canonical `findings.md` scaffolding.
- **`data/adversarial_probes.json`**: Curated probe inputs surfaced in `cr.py review` / `verify` output when the diff modifies security- or concurrency-sensitive surfaces.
