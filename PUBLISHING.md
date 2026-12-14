# Publishing

This repository is prepared for npm Trusted Publishing (OIDC), but npm requires the package to exist before a trusted publisher can be configured.

1. First publish `dsh-ee-audit-evidence@0.1.0` manually with a valid npm token or the npmjs.com web UI.
2. Open https://www.npmjs.com/package/dsh-ee-audit-evidence/access → Trusted Publishing → GitHub Actions.
3. Repository: `PerryLink/dsh-ee-audit-evidence`; Workflow: `release.yml`; Environment: empty; Permission: publish.
4. Push a `v*` tag; `release.yml` runs tests and publishes with provenance.

Status (2026-12-15): GitHub published; npm not published yet (the current NPM_TOKEN fails auth).
