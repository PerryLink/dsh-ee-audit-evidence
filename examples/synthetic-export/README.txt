DSH / dsh-ee synthetic audit evidence export (TEMPLATE — SYNTHETIC DATA ONLY)

Package contents (this directory):
  manifest.json   Signed evidence pack (schema: audit-evidence-pack 0.1.0)
  events.jsonl    One normalized evidence event per line (same order as manifest.events)
  README.txt      This file
  SHA256SUMS      sha256sum -c SHA256SUMS

Verification (run from the enterprise MVP root):
  node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json
  node scripts/verify-pack.mjs examples/synthetic-export/manifest.json

Chain and signature:
  chainId : lab-chain-20261214-01
  events  : 7
  headHash: e4fa42c7377b6299cb3e62a1131005430a391161fa5fc74ebbbd478559b340b6
  signature: Ed25519 (embedded lab public key; production must pin the key out of band)

WARNING: synthetic lab data only; no customer data. This pack is NOT a certification,
audit opinion, or proof that source records were authentic. The hash chain was computed
at export time and only proves the pack has not changed since export.
