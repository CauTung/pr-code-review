# `pr-code-review` Resources Catalog

Machine-readable rule packs, draft templates, and adversarial probe vectors used by `scripts/` and referenced by `SKILL.md`.

```text
resources/
├── rule_packs/               # Stack-matched rules auto-loaded by diff_risk_audit.py
│   ├── shopify_liquid.json
│   ├── frontend_web.json
│   ├── php_cms.json
│   ├── backend_api.json
│   ├── security_backend.json
│   ├── iac_and_edge.json
│   ├── database_migrations.json
│   └── seo_geo.json
├── templates/                # SSOT draft templates loaded by findings.py & clickup_bridge.py
│   ├── findings.md
│   ├── gitlab_review.md
│   ├── gitlab_re_review.md
│   ├── gitlab_approved.md
│   ├── clickup_review_status.md
│   ├── clickup_merged.md
│   └── clickup_pm_et.md
└── data/
    └── adversarial_probes.json # Bypass/edge-case prompts surfaced on matching risk surfaces
```

- **`rule_packs/*.json`**: Auto-loaded by `Detected Stack` (or selected explicitly / disabled via `config/local.json -> review.builtin_rule_packs`).
- **`templates/*.md`**: Single Source of Truth for `cr.py clickup-draft` and canonical `findings.md` scaffolding.
- **`data/adversarial_probes.json`**: Curated probe inputs surfaced in `cr.py review` / `verify` output when the diff modifies security- or concurrency-sensitive surfaces.
