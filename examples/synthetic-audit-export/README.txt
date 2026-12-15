DSH / dsh-ee audit evidence export (audit-evidence-pack 0.1.0)

Package contents (this directory):
  manifest.json   Signed evidence pack (schema: audit-evidence-pack 0.1.0)
  events.jsonl    One normalized evidence event per line (same order as manifest.events)
  README.txt      This file
  SHA256SUMS      Run: sha256sum -c SHA256SUMS

Source: dsh-ee GET /api/admin/audit (control-plane audit_logs; normalized evidence events)
Export time (UTC): 2026-12-14T06:10:00Z
Pack ID: ep_20261214_audit001
Events: 12
Auth mode: cookie (credential values are never stored in this package)

Verification (run from the enterprise MVP root):
  node scripts/verify-pack.mjs examples/synthetic-audit-export/manifest.json
  (cd examples/synthetic-audit-export && sha256sum -c SHA256SUMS)

Chain and signature:
  chainId : chain-20261214_audit001
  headHash: 0dc8587c8cb5a23af92fe66dbbb87bc42764440bea5828f83c34122ddba70642
  signature: Ed25519 (keyId lab-ephemeral-2026-12-14; ephemeral in-memory key; production must pin a trusted key)

WARNING: NOT A CERTIFICATION. The hash chain and signature were computed at export time
and only prove that this pack has not changed since export; they do not prove source
records were authentic, complete, or unaltered in the database. Derived result.status
values marked "unknown" must not be read as success. Handle per classification; do not
publish this package.

Limitations (full machine-readable list in manifest.json):
  - SYNTHETIC LAB DATA ONLY: all principals, hosts, ids and events are fictional; no customer data, real tokens, or production logs are included.
  - TEMPLATE, NOT A CERTIFICATION: this pack is an evidence-preparation example; it is not a 等保测评 conclusion, ISO 27001 certification, SOC 2 report, or legal opinion.
  - NOT A CERTIFICATION: this pack is an evidence artifact, not a 等保测评 conclusion, ISO 27001 certification, SOC 2 report, or legal opinion; it does not establish compliance and must be reviewed by the assessment team.
  - AUTH MODE: this export used web session cookie (dsh_ee_session); credential values are never stored in the pack or logs. dsh-ee main registers GET /api/admin/audit as a web-session route (requireUser + audit.view) and does not accept Authorization: Bearer on that route (verified against commit 8036b15, 2026-11-25); Bearer only works with a gateway/fork/newer deployment that accepts it.
  - SIGNING KEY: an ephemeral Ed25519 key pair was generated in memory for this run and was not persisted; the public key is embedded only for offline verification. Production exports MUST use --signing-key (DSH_EE_AUDIT_SIGNING_KEY) with protected key custody, and verifiers must pin the trusted public key out of band.
  - SCOPE: source is dsh-ee control-plane audit_logs read via GET /api/admin/audit only. DSH host approval/session events, endpoint/EDR telemetry, network logs, application data, and organisational/HR/physical controls are not included in this export.
  - EXPORT-TIME INTEGRITY ONLY: the SHA-256 event chain and Ed25519 signature were computed at export time and prove only that this pack has not changed since export. They do not prove that source records were authentic, complete, or unaltered in the dsh-ee database.
  - SOURCE GAPS: dsh-ee audit_logs has no explicit outcome column, no request_id/trace_id, no source-side hash chain/HMAC/WORM/external anchor, no retention field, and audit writes fail open (only logged) while POST /api/local/audit is a weak-reporting local-extension call; missing events and unprovable causality are possible. Monitor audit-write failures and retain DB backups.
  - OUTCOME DERIVATION: result.status is collector-derived, not a source fact. In this export 3 event(s) were derived success, 3 failure, 1 denied, 5 unknown. "unknown" (5) means dsh-ee recorded no outcome evidence and MUST NOT be read as success.
  - DERIVED FIELDS: action.category, outcome, approval mapping, principal type/authMethod, resource.type, source.component, and controlCoverage are collector-derived from action names/fields per schema/source-field-mapping.yaml; reviewer must confirm them. Unmapped actions fall back to category "other".
  - ANONYMOUS/PLACEHOLDER PRINCIPALS: 2 event(s) had no actor_id (e.g., failed logins, system jobs, some token/service actions) and 1 used a documented placeholder id such as "anonymous", "system", "service:token:<id>", "agent:anonymous", or "local:unrecorded"; these placeholders are not verified human identities.
  - SOURCE FIELD GAPS: actor_name missing in 1; actor_display_name missing in 3; actor_department missing in 3; ip missing in 2; client missing in 2; target missing in 1 (resource omitted); token_id absent in 9; detail absent/empty in 2. No missing source value was fabricated; omitted fields are absent in the events.
  - DETAIL REDACTION: detail is allowlist-filtered (kept 24 of 29 field(s) across 12 record(s)); 5 non-allowlisted field(s) in 5 record(s) were omitted, along with 0 allowlisted field(s) whose value was null/invalid/oversized. Dropped field names/values are never copied into this pack. Free-text notes/reasons and raw arguments are not included; target and IP are retained as recorded and must be handled as confidential.
  - SOURCE TRUNCATION: dsh-ee truncates actor_name 64, target 255, ip 64 and client 128 runes at write time; overlong values are permanently lost before export.
  - QUERY-TIME JOIN VALUES: actor_display_name and actor_department are read from the users table at query time and may not reflect the values at event time.
  - IP CAVEAT: sourceIp is recorded as observed by dsh-ee; with a loopback/private peer dsh-ee takes the last X-Forwarded-For hop, so reverse-proxy misconfiguration can record the proxy IP. sourceIp is not independently validated by this collector.
  - CLOCK TRUST: timestamps rely on source and collector host clocks/NTP and are normalized to UTC RFC 3339 at millisecond precision (sub-millisecond source precision is truncated). No independent time attestation is included.
  - FILTERS: server-side/local filter parameters were since=2026-12-14T00:00:00Z. The exported events are only the matching subset; other audit records may exist outside the window/filters.
  - DATA HANDLING: this pack contains audit records (usernames, IPs, targets, identifiers) from the configured dsh-ee instance; handle it per its classification, do not publish it, and apply the stated retention/disposal policy.
  - CONTROL COVERAGE: controlCoverage is a collector-proposed mapping from event categories to control IDs; it is not an assessment conclusion and must be reviewed against the organisation scope/SoA.
