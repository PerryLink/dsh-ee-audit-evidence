#!/usr/bin/env node
/**
 * dsh-ee audit export CLI.
 *
 * Reads dsh-ee audit_logs from GET /api/admin/audit (paginated, read-only),
 * maps each row strictly to schema/audit-evidence-pack.schema.json (v0.1.0),
 * computes the SHA-256 event chain + Ed25519 signature via lib/integrity.mjs,
 * writes manifest.json + events.jsonl + README.txt + SHA256SUMS, and verifies
 * the result with lib/verify-pack-core.mjs (same core as scripts/verify-pack.mjs).
 *
 * Auth reality (verified against hikariming/dsh-ee main @ 8036b15, 2026-11-25):
 *   GET /api/admin/audit is registered as `prm(... rbac.AuditView)` = web
 *   session cookie (`dsh_ee_session`) + `audit.view`. Authorization: Bearer is
 *   NOT accepted by that route in stock dsh-ee main. This CLI therefore supports
 *   both `--cookie` / DSH_EE_COOKIE (stock main) and `--token` / DSH_EE_TOKEN
 *   (Bearer; for a gateway, fork, or future deployment that accepts it).
 *   Credentials are only sent in request headers and are never printed or
 *   written to disk.
 *
 * Exit codes:
 *   0 success
 *   1 internal/export/post-write verification error
 *   2 usage/config error (bad flags, invalid timestamp, non-empty --out, bad key)
 *   3 authentication/authorization failure (HTTP 401/403)
 *   4 no records matched (empty result; no pack is written)
 *   5 network/timeout failure
 *   6 upstream/API/protocol error (other HTTP status, redirect, malformed JSON, bad page)
 *
 * Synthetic data only in tests/examples; do not commit real audit data or keys.
 */

import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  ENTERPRISE_ROOT,
  MappingError,
  aggregateDiagnostics,
  buildControlCoverage,
  canonicalRecordId,
  cleanSourceString,
  formatRfc3339,
  isPlainObject,
  loadActionCatalog,
  normalizeAuditRow,
  parseCliTimestamp,
  parseSourceTimestamp,
} from '../lib/ee-audit-map.mjs'
import { chainEvents, generateSigningKeyPair, sha256Hex, signPack } from '../lib/integrity.mjs'
import { verifyPack } from '../lib/verify-pack-core.mjs'

export const EXIT = Object.freeze({
  OK: 0,
  ERROR: 1,
  USAGE: 2,
  AUTH: 3,
  EMPTY: 4,
  NETWORK: 5,
  API: 6,
})

const TOOL = 'scripts/audit-export.mjs'
const PACKAGE_JSON = JSON.parse(readFileSync(join(ENTERPRISE_ROOT, 'package.json'), 'utf8'))
const TOOL_NAME = PACKAGE_JSON.name ?? 'dsh-ee-audit-evidence'
const TOOL_VERSION = PACKAGE_JSON.version ?? '0.1.0'
const GENERATOR_NAME = 'dsh-ee-audit-evidence'
const PACK_ID_RE = /^ep_[a-z0-9][a-z0-9_-]{7,63}$/
const DEFAULT_PAGE_SIZE = 200
const DEFAULT_TIMEOUT_MS = 15000
const MAX_TIMEOUT_MS = 600000
const DEFAULT_RETENTION_DAYS = 1095
const DEFAULT_FRAMEWORKS = Object.freeze([
  'GB/T 22239-2019 L3 (general requirements)',
  'ISO/IEC 27001:2022 Annex A',
  'SOC 2 TSC (2017, 2022 PoF)',
])
const RETENTION_BASIS = Object.freeze([
  'PRC Cybersecurity Law (2025 amendment) Art. 23(3): retain related network logs for at least six months (180 days)',
  'GB/T 22239-2019 8.1.4.3 c) / 8.1.5.4 d): protect audit records, back up, and retain per legal requirements',
  'Suggested enterprise evidence-pack retention: 3 years (1095 days) for audit cycles; adjust to legal/regulatory obligations',
])
const DISPOSAL_METHOD =
  'After retainUntil and absent legal hold: approved disposal ticket, cryptographic erase of encrypted copies/media, certificate of destruction; underlying audit logs may need longer statutory retention.'
const REDACTION_RULES = Object.freeze([
  'no-secrets',
  'no-tokens',
  'no-passwords',
  'no-cookies',
  'no-raw-tool-args',
  'allowlist-detail-values',
  'free-text-notes-omitted',
  'ip-retained-as-recorded',
  'target-retained-as-recorded',
])
const USAGE = `dsh-ee audit export CLI (audit-evidence-pack 0.1.0)

Reads GET /api/admin/audit with pagination and writes a signed evidence pack:
  manifest.json  events.jsonl  README.txt  SHA256SUMS

Usage:
  node scripts/audit-export.mjs --base-url <url> --out <dir> [options]

Connection and filters:
  --base-url <url>        dsh-ee base URL (env DSH_EE_BASE_URL); no embedded credentials
  --token <token>         Bearer token for deployments/gateways that accept it
                          (env DSH_EE_TOKEN; never printed; prefer env over argv)
  --cookie <cookie>       Web session cookie for stock dsh-ee main, e.g.
                          "dsh_ee_session=<value>" or just "<value>"
                          (env DSH_EE_COOKIE; never printed; prefer env over argv)
  --out <dir>             Output directory (required; must be empty unless --force)
  --since <time>          Lower bound, inclusive: RFC 3339 or YYYY-MM-DD (UTC)
  --until <time>          Upper bound, exclusive: RFC 3339 or YYYY-MM-DD (UTC)
  --limit <n>             Maximum events to export (newest matching records first)
  --page-size <n>         Page size sent to the API, 1..200 (default ${DEFAULT_PAGE_SIZE})
  --action <name>         Pass-through action filter (exact, or prefix ending in ".")
  --actor <id>            Pass-through actor user id filter
  --via <value>           Pass-through via filter (web|token|agent|system|cli|...)
  --q <text>              Pass-through case-insensitive search (server-side; max 100 chars)
  --timeout-ms <n>        Per-request timeout in ms (default ${DEFAULT_TIMEOUT_MS}; env DSH_EE_TIMEOUT_MS)
  --no-healthz            Skip the best-effort GET /healthz version probe

Pack metadata:
  --org-name <text>       Organization name (env DSH_EE_ORG_NAME)
  --tenant-id <text>      Tenant id (env DSH_EE_TENANT_ID)
  --environment <env>     production|staging|lab (env DSH_EE_ENVIRONMENT; default production)
  --contact <text>        Evidence contact mailbox/team (env DSH_EE_CONTACT)
  --classification <c>    internal|confidential|restricted (default confidential)
  --host-label <text>     Host label for scope.hosts (default: base URL host)
  --product-version <v>   Override source.productVersion (default: /healthz or unknown)
  --operator <text>       Export operator label, never a secret (env DSH_EE_AUDIT_OPERATOR)
  --retention-days <n>    Evidence retention days, >= 180 (default ${DEFAULT_RETENTION_DAYS})
  --legal-hold            Set legalHold=true on pack and events
  --limitation <text>     Append a custom limitation (repeatable; min 10 chars)
  --export-time <time>    Override export clock (RFC 3339) for reproducible fixtures
  --pack-id <id>          Override packId (pattern ep_...)
  --run-id <id>           Override generator.runId

Signing:
  --signing-key <file>    PKCS8 PEM Ed25519 private key (env DSH_EE_AUDIT_SIGNING_KEY)
  --key-id <id>           Signature key id (env DSH_EE_AUDIT_KEY_ID)
  --ephemeral-key         Force a fresh in-memory key pair (not persisted; lab use only)
  Without --signing-key, an ephemeral key is generated and disclosed in limitations.

Output control:
  --force                 Overwrite manifest.json/events.jsonl/README.txt/SHA256SUMS
                          in a non-empty --out directory (other files are untouched)
  --help, -h              Show this help
  --version               Show CLI version

Exit codes:
  0 ok; 1 internal/verify error; 2 usage/config; 3 auth (401/403);
  4 empty result; 5 network/timeout; 6 upstream API/protocol error

Auth note:
  On stock dsh-ee main (commit 8036b15, 2026-11-25), GET /api/admin/audit is a
  web-session route (cookie dsh_ee_session + permission audit.view); Bearer
  tokens are not accepted by that route. Use --cookie/DSH_EE_COOKIE for stock
  dsh-ee main; use --token/DSH_EE_TOKEN only if your deployment/gateway accepts
  Bearer. Credentials are never printed and never written to the pack. Redirects
  are refused to avoid leaking credentials.
`

class CliError extends Error {
  constructor(message, exitCode = EXIT.ERROR, { code = 'error' } = {}) {
    super(message)
    this.name = 'CliError'
    this.exitCode = exitCode
    this.code = code
  }
}

function usageError(message) {
  return new CliError(message, EXIT.USAGE, { code: 'usage' })
}

// ---------------------------------------------------------------------------
// Argument parsing / config
// ---------------------------------------------------------------------------

const VALUE_OPTIONS = new Map([
  ['--base-url', 'baseUrl'],
  ['--token', 'token'],
  ['--cookie', 'cookie'],
  ['--out', 'out'],
  ['--since', 'since'],
  ['--until', 'until'],
  ['--limit', 'limit'],
  ['--page-size', 'pageSize'],
  ['--action', 'action'],
  ['--actor', 'actor'],
  ['--via', 'via'],
  ['--q', 'q'],
  ['--timeout-ms', 'timeoutMs'],
  ['--signing-key', 'signingKey'],
  ['--key-id', 'keyId'],
  ['--org-name', 'orgName'],
  ['--tenant-id', 'tenantId'],
  ['--environment', 'environment'],
  ['--contact', 'contact'],
  ['--classification', 'classification'],
  ['--retention-days', 'retentionDays'],
  ['--host-label', 'hostLabel'],
  ['--product-version', 'productVersion'],
  ['--operator', 'operator'],
  ['--export-time', 'exportTime'],
  ['--pack-id', 'packId'],
  ['--run-id', 'runId'],
])

const FLAG_OPTIONS = new Map([
  ['--ephemeral-key', 'ephemeralKey'],
  ['--legal-hold', 'legalHold'],
  ['--no-healthz', 'noHealthz'],
  ['--force', 'force'],
])

const REPEAT_OPTIONS = new Map([['--limitation', 'limitations']])

export function parseArgv(argv) {
  const opts = { limitations: [] }
  let help = false
  let version = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--help' || arg === '-h') {
      help = true
      continue
    }
    if (arg === '--version') {
      version = true
      continue
    }
    if (!arg.startsWith('--')) {
      // Never echo a positional value: a misplaced credential must not be printed.
      throw usageError('unexpected positional argument; use --help for usage')
    }
    let name = arg
    let inlineValue
    const eq = arg.indexOf('=')
    if (eq >= 0) {
      name = arg.slice(0, eq)
      inlineValue = arg.slice(eq + 1)
    }
    if (FLAG_OPTIONS.has(name)) {
      if (inlineValue !== undefined) throw usageError(`option ${name} does not take a value`)
      opts[FLAG_OPTIONS.get(name)] = true
      continue
    }
    if (VALUE_OPTIONS.has(name) || REPEAT_OPTIONS.has(name)) {
      let value = inlineValue
      if (value === undefined) {
        if (i + 1 >= argv.length) throw usageError(`missing value for ${name}`)
        value = argv[++i]
      }
      if (REPEAT_OPTIONS.has(name)) {
        opts[REPEAT_OPTIONS.get(name)].push(value)
      } else {
        opts[VALUE_OPTIONS.get(name)] = value
      }
      continue
    }
    // Unknown option: echo only the flag name (never its possible value).
    throw usageError(`unknown option: ${name}`)
  }
  return { opts, help, version }
}

function envValue(name) {
  const raw = process.env[name]
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  return trimmed === '' ? undefined : trimmed
}

function assertNoControl(value, label) {
  if (/[\u0000-\u001f\u007f]/.test(value)) throw usageError(`${label} contains control characters`)
}

function parsePositiveInt(raw, label, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!/^\d+$/.test(String(raw).trim())) throw usageError(`${label} must be an integer >= ${min}`)
  const n = Number(String(raw).trim())
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw usageError(`${label} must be an integer between ${min} and ${max}`)
  }
  return n
}

function normalizeToken(raw) {
  let token = raw.trim()
  token = token.replace(/^Bearer\s+/i, '').trim()
  if (token === '') throw usageError('--token/DSH_EE_TOKEN is empty')
  if (/\s/.test(token) || /[\u0000-\u001f\u007f]/.test(token)) {
    throw usageError('token contains whitespace or control characters')
  }
  return token
}

function normalizeCookie(raw) {
  let cookie = raw.trim()
  if (cookie === '') throw usageError('--cookie/DSH_EE_COOKIE is empty')
  assertNoControl(cookie, 'cookie')
  // Bare value is treated as the dsh-ee web session cookie; a full "name=value"
  // header (or multiple cookies separated by ";") is passed through unchanged.
  if (!cookie.includes('=')) cookie = `dsh_ee_session=${cookie}`
  return cookie
}

function normalizeBaseUrl(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') throw usageError('--base-url/DSH_EE_BASE_URL is required')
  const s = raw.trim()
  let url
  try {
    url = new URL(s)
  } catch {
    throw usageError('--base-url is not a valid absolute URL')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw usageError('--base-url must use http:// or https://')
  }
  if (url.username || url.password) {
    throw usageError('--base-url must not contain embedded credentials; pass --token/--cookie instead')
  }
  if (url.search || url.hash) {
    throw usageError('--base-url must not contain a query string or fragment')
  }
  const pathname = url.pathname.replace(/\/+$/, '')
  const base = `${url.origin}${pathname}`
  const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(url.hostname) || url.hostname.startsWith('127.')
  return {
    base,
    host: url.host,
    processHost: url.hostname,
    protocol: url.protocol,
    loopback,
    plaintextHttp: url.protocol === 'http:' && !loopback,
  }
}

function checkOutputDir(raw, force) {
  const display = raw.replace(/\/+$/, '') || '.'
  const abs = resolve(raw)
  if (existsSync(abs)) {
    const st = statSync(abs)
    if (!st.isDirectory()) throw usageError(`--out exists and is not a directory: ${abs}`)
    const entries = readdirSync(abs)
    if (entries.length > 0 && !force) {
      throw usageError(
        `output directory is not empty: ${abs}. Use --force to overwrite manifest.json/events.jsonl/README.txt/SHA256SUMS (other files are left untouched).`,
      )
    }
  }
  return { abs, display }
}

function resolveSigning(raw) {
  if (raw.ephemeralKey && raw.signingKeyFlag !== undefined) throw usageError('use either --signing-key or --ephemeral-key, not both')
  if (raw.signingKey !== undefined && String(raw.signingKey).trim() === '') throw usageError('--signing-key/DSH_EE_AUDIT_SIGNING_KEY must not be empty')
  const explicitKeyId = raw.keyId ?? envValue('DSH_EE_AUDIT_KEY_ID')
  if (explicitKeyId !== undefined) {
    const k = String(explicitKeyId).trim()
    if (!k || k.length > 128 || /[\u0000-\u001f\u007f]/.test(k)) {
      throw usageError('--key-id/DSH_EE_AUDIT_KEY_ID must be 1..128 printable characters')
    }
    raw = { ...raw, keyId: k }
  }
  if (raw.signingKey !== undefined) {
    const keyPath = resolve(raw.signingKey)
    if (!existsSync(keyPath)) throw usageError(`signing key file not found: ${keyPath}`)
    let privateKeyPem
    try {
      privateKeyPem = readFileSync(keyPath, 'utf8')
    } catch {
      throw usageError(`cannot read signing key file: ${keyPath}`)
    }
    let key
    try {
      key = createPrivateKey(privateKeyPem)
    } catch {
      throw usageError('signing key is not a valid PKCS8 PEM private key')
    }
    if (key.asymmetricKeyType !== 'ed25519') throw usageError('signing key must be an Ed25519 private key')
    const publicKeyPem = createPublicKey(key).export({ type: 'spki', format: 'pem' }).toString()
    const keyId = raw.keyId ?? `key-${sha256Hex(publicKeyPem).slice(0, 16)}`
    return { mode: 'persistent', privateKeyPem, publicKeyPem, keyId, keyPath }
  }
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair()
  const keyId = raw.keyId ?? `ephemeral-${formatRfc3339(Date.now()).slice(0, 10).replace(/-/g, '')}`
  return { mode: 'ephemeral', privateKeyPem, publicKeyPem, keyId }
}

export function resolveConfig(opts) {
  const baseUrlRaw = opts.baseUrl ?? envValue('DSH_EE_BASE_URL')
  const base = normalizeBaseUrl(baseUrlRaw)

  const tokenRaw = opts.token !== undefined ? opts.token : envValue('DSH_EE_TOKEN')
  const token = tokenRaw !== undefined ? normalizeToken(tokenRaw) : undefined
  const cookieRaw = opts.cookie !== undefined ? opts.cookie : envValue('DSH_EE_COOKIE')
  const cookie = cookieRaw !== undefined ? normalizeCookie(cookieRaw) : undefined

  if (opts.out === undefined || String(opts.out).trim() === '') throw usageError('--out is required')
  const out = checkOutputDir(String(opts.out), Boolean(opts.force))

  const sinceRaw = opts.since
  const untilRaw = opts.until
  const sinceMs = sinceRaw !== undefined ? parseCliTimestamp(sinceRaw) : null
  if (sinceRaw !== undefined && sinceMs === null) throw usageError('--since must be RFC 3339 (e.g. 2026-12-14T00:00:00Z) or YYYY-MM-DD')
  const untilMs = untilRaw !== undefined ? parseCliTimestamp(untilRaw) : null
  if (untilRaw !== undefined && untilMs === null) throw usageError('--until must be RFC 3339 (e.g. 2026-12-14T00:00:00Z) or YYYY-MM-DD')
  if (sinceMs !== null && untilMs !== null && sinceMs >= untilMs) throw usageError('--since must be earlier than --until')

  const limit = opts.limit !== undefined ? parsePositiveInt(opts.limit, '--limit') : null
  const pageSize = opts.pageSize !== undefined ? parsePositiveInt(opts.pageSize, '--page-size', { min: 1, max: 200 }) : DEFAULT_PAGE_SIZE
  const timeoutRaw = opts.timeoutMs ?? envValue('DSH_EE_TIMEOUT_MS')
  const timeoutMs = timeoutRaw !== undefined ? parsePositiveInt(timeoutRaw, '--timeout-ms', { min: 1, max: MAX_TIMEOUT_MS }) : DEFAULT_TIMEOUT_MS

  const action = opts.action !== undefined ? opts.action.trim() : ''
  if (action) {
    assertNoControl(action, '--action')
    if (action.length > 128) throw usageError('--action is too long (max 128 chars)')
  }
  // dsh-ee stores/compares via values in lowercase; normalize so --via WEB works.
  const viaFilter = opts.via !== undefined ? opts.via.trim().toLowerCase() : ''
  if (viaFilter) {
    assertNoControl(viaFilter, '--via')
    if (viaFilter.length > 64) throw usageError('--via is too long (max 64 chars)')
  }
  const q = opts.q !== undefined ? opts.q.trim() : ''
  if (q) {
    assertNoControl(q, '--q')
    if ([...q].length > 100) throw usageError('--q is limited to 100 characters by dsh-ee')
  }
  let actorId = null
  if (opts.actor !== undefined) {
    actorId = parsePositiveInt(opts.actor, '--actor', { min: 1 })
    actorId = String(actorId)
  }

  const exportTimeRaw = opts.exportTime
  let generatedAtMs = Date.now()
  if (exportTimeRaw !== undefined) {
    const parsed = parseCliTimestamp(exportTimeRaw)
    if (parsed === null) throw usageError('--export-time must be RFC 3339 or YYYY-MM-DD (UTC)')
    generatedAtMs = parsed
  }
  generatedAtMs = Math.floor(generatedAtMs / 1000) * 1000
  const generatedAt = formatRfc3339(generatedAtMs)

  let packId = opts.packId
  if (packId !== undefined) {
    packId = packId.trim()
    if (!PACK_ID_RE.test(packId)) throw usageError('--pack-id must match ^ep_[a-z0-9][a-z0-9_-]{7,63}$')
  } else {
    packId = `ep_${generatedAt.slice(0, 10).replace(/-/g, '')}_${randomBytes(4).toString('hex')}`
  }
  if (!PACK_ID_RE.test(packId)) throw usageError('derived packId is invalid')

  const runIdRaw = opts.runId ?? `run-${generatedAt.replace(/[-:]/g, '')}-${randomBytes(3).toString('hex')}`
  const runId = String(runIdRaw).trim()
  if (!runId || runId.length > 128) throw usageError('--run-id must be 1..128 characters')
  assertNoControl(runId, '--run-id')

  const environmentRaw = opts.environment ?? envValue('DSH_EE_ENVIRONMENT')
  const environment = environmentRaw ?? 'production'
  if (!['production', 'staging', 'lab'].includes(environment)) throw usageError('--environment must be production|staging|lab')
  const classificationRaw = opts.classification ?? envValue('DSH_EE_CLASSIFICATION')
  const classification = classificationRaw ?? 'confidential'
  if (!['internal', 'confidential', 'restricted'].includes(classification)) {
    throw usageError('--classification must be internal|confidential|restricted')
  }
  const orgNameRaw = opts.orgName ?? envValue('DSH_EE_ORG_NAME')
  const tenantIdRaw = opts.tenantId ?? envValue('DSH_EE_TENANT_ID')
  const contactRaw = opts.contact ?? envValue('DSH_EE_CONTACT')
  const hostLabelRaw = opts.hostLabel ?? envValue('DSH_EE_HOST_LABEL')
  const productVersionRaw = opts.productVersion ?? envValue('DSH_EE_PRODUCT_VERSION')
  const operatorRaw = opts.operator ?? envValue('DSH_EE_AUDIT_OPERATOR')
  for (const [label, value] of [
    ['--org-name', orgNameRaw],
    ['--tenant-id', tenantIdRaw],
    ['--contact', contactRaw],
    ['--host-label', hostLabelRaw],
    ['--product-version', productVersionRaw],
    ['--operator', operatorRaw],
  ]) {
    if (value !== undefined) {
      assertNoControl(String(value), label)
      if (String(value).trim().length > 256) throw usageError(`${label} is too long (max 256 chars)`)
    }
  }
  if (contactRaw !== undefined && contactRaw.trim().length < 3) throw usageError('--contact must be at least 3 characters')
  if (productVersionRaw !== undefined && productVersionRaw.trim() === '') throw usageError('--product-version must not be empty')
  if (orgNameRaw !== undefined && orgNameRaw.trim() === '') throw usageError('--org-name must not be empty')
  if (tenantIdRaw !== undefined && tenantIdRaw.trim() === '') throw usageError('--tenant-id must not be empty')
  if (hostLabelRaw !== undefined && hostLabelRaw.trim() === '') throw usageError('--host-label must not be empty')
  if (operatorRaw !== undefined && operatorRaw.trim() === '') throw usageError('--operator must not be empty')

  const retentionRaw = opts.retentionDays ?? envValue('DSH_EE_RETENTION_DAYS')
  const retentionDays = retentionRaw !== undefined ? parsePositiveInt(retentionRaw, '--retention-days', { min: 180 }) : DEFAULT_RETENTION_DAYS
  const legalHold = Boolean(opts.legalHold)

  const customLimitations = []
  for (const item of opts.limitations ?? []) {
    const s = String(item).trim()
    assertNoControl(s, '--limitation')
    if (s.length < 10) throw usageError('--limitation must be at least 10 characters')
    if (s.length > 1000) throw usageError('--limitation is too long (max 1000 chars)')
    customLimitations.push(s)
  }

  const signingKeyFlag = opts.signingKey
  const signingKeyEnv = envValue('DSH_EE_AUDIT_SIGNING_KEY')
  const signing = resolveSigning({
    signingKey: opts.ephemeralKey ? undefined : (signingKeyFlag ?? signingKeyEnv),
    signingKeyFlag,
    ephemeralKey: Boolean(opts.ephemeralKey),
    keyId: opts.keyId,
  })

  const authMode = token && cookie ? 'cookie+bearer' : token ? 'bearer' : cookie ? 'cookie' : 'none'
  const secrets = [token, cookie].filter(Boolean)

  return {
    base: base.base,
    baseHost: base.host,
    baseProtocol: base.protocol,
    plaintextHttp: base.plaintextHttp,
    outAbs: out.abs,
    outDisplay: out.display,
    force: Boolean(opts.force),
    token,
    cookie,
    authMode,
    secrets,
    sinceMs,
    untilMs,
    limit,
    pageSize,
    action: action || null,
    actorId,
    via: viaFilter || null,
    q: q || null,
    timeoutMs,
    generatedAtMs,
    generatedAt,
    packId,
    runId,
    environment,
    environmentExplicit: environmentRaw !== undefined,
    classification,
    orgName: orgNameRaw !== undefined ? orgNameRaw.trim() : 'Unspecified organization (--org-name not provided)',
    orgNameExplicit: orgNameRaw !== undefined,
    tenantId: tenantIdRaw !== undefined ? tenantIdRaw.trim() : 'unspecified',
    tenantIdExplicit: tenantIdRaw !== undefined,
    contact: contactRaw !== undefined ? contactRaw.trim() : null,
    hostLabel: hostLabelRaw !== undefined ? hostLabelRaw.trim() : base.host,
    productVersion: productVersionRaw !== undefined ? productVersionRaw.trim() : null,
    noHealthz: Boolean(opts.noHealthz),
    operator: operatorRaw !== undefined ? operatorRaw.trim() : null,
    retentionDays,
    legalHold,
    customLimitations,
    signing,
  }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

function redactSecrets(text, cfg) {
  let out = String(text ?? '')
  for (const secret of cfg?.secrets ?? []) {
    if (!secret) continue
    out = out.split(secret).join('[REDACTED]')
    // Also redact cookie values after "=" for full cookie headers.
    const eq = secret.indexOf('=')
    if (eq >= 0) {
      for (const part of secret.split(';')) {
        const v = part.slice(part.indexOf('=') + 1).trim()
        if (v.length >= 4) out = out.split(v).join('[REDACTED]')
      }
    }
  }
  return out.replace(/[\u0000-\u001f\u007f]/g, ' ').trim()
}

function sanitizeSnippet(value, max = 160) {
  if (typeof value !== 'string') return ''
  const s = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim()
  return s.length > max ? `${s.slice(0, max)}…` : s
}

async function readResponseText(res, maxBytes = 65536) {
  const lenHeader = res.headers.get('content-length')
  if (lenHeader && Number(lenHeader) > maxBytes) {
    try {
      await res.body?.cancel()
    } catch {}
    return ''
  }
  try {
    const text = await res.text()
    return text.length > maxBytes ? text.slice(0, maxBytes) : text
  } catch {
    return ''
  }
}

async function readApiError(res, cfg) {
  const text = await readResponseText(res, 8192)
  let code = ''
  let message = ''
  try {
    const body = JSON.parse(text)
    if (isPlainObject(body)) {
      if (typeof body.code === 'string') code = sanitizeSnippet(body.code, 64)
      if (typeof body.error === 'string') message = sanitizeSnippet(redactSecrets(body.error, cfg), 160)
      else if (typeof body.message === 'string') message = sanitizeSnippet(redactSecrets(body.message, cfg), 160)
    }
  } catch {}
  return { code, message }
}

function classifyFetchError(err, cfg, context) {
  const causeCode = err?.cause?.code ?? err?.code ?? ''
  const msg = String(err?.message ?? '')
  const timedOut =
    err?.name === 'TimeoutError' ||
    err?.name === 'AbortError' ||
    /timeout/i.test(msg) ||
    /TIMEOUT/i.test(String(causeCode))
  if (timedOut) {
    return new CliError(`request timed out after ${cfg.timeoutMs} ms (${context})`, EXIT.NETWORK, { code: 'timeout' })
  }
  const code = causeCode || err?.name || 'network_error'
  return new CliError(`network error (${code}) while requesting ${context}`, EXIT.NETWORK, { code: 'network' })
}

function buildRequestHeaders(cfg, { auth = true } = {}) {
  const headers = {
    accept: 'application/json',
    'user-agent': `dsh-ee-audit-export/${TOOL_VERSION}`,
  }
  if (auth) {
    if (cfg.token) headers.authorization = `Bearer ${cfg.token}`
    if (cfg.cookie) headers.cookie = cfg.cookie
  }
  return headers
}

function authFailureMessage(status, info, cfg) {
  const codePart = info.code ? ` [${info.code}]` : ''
  const msgPart = info.message ? `: ${info.message}` : ''
  const credentialHint =
    cfg.authMode === 'none'
      ? ' No token or cookie credential was configured.'
      : ''
  if (status === 401) {
    return (
      `authentication failed (HTTP 401${codePart}) for GET /api/admin/audit${msgPart}.${credentialHint} ` +
      'Stock dsh-ee main registers this route as web-session-only (requireUser + audit.view); provide --cookie/DSH_EE_COOKIE (cookie dsh_ee_session) from an authorized audit.view web session, or --token/DSH_EE_TOKEN only if your deployment/gateway accepts Bearer.'
    )
  }
  return (
    `authorization failed (HTTP 403${codePart}) for GET /api/admin/audit${msgPart}.${credentialHint} ` +
    'The authenticated session/principal lacks the audit.view permission for this route.'
  )
}

async function fetchAuditPage(cfg, params) {
  const context = 'GET /api/admin/audit'
  const url = `${cfg.base}/api/admin/audit?${params.toString()}`
  let res
  try {
    res = await fetch(url, {
      method: 'GET',
      headers: buildRequestHeaders(cfg),
      redirect: 'manual',
      signal: AbortSignal.timeout(cfg.timeoutMs),
    })
  } catch (err) {
    throw classifyFetchError(err, cfg, context)
  }
  if (res.status >= 300 && res.status < 400) {
    try {
      await res.body?.cancel()
    } catch {}
    throw new CliError(
      `unexpected redirect (HTTP ${res.status}) from ${context}; refusing to follow redirects to avoid leaking Authorization/Cookie. Point --base-url at the final endpoint.`,
      EXIT.API,
      { code: 'redirect_refused' },
    )
  }
  if (res.status === 401 || res.status === 403) {
    const info = await readApiError(res, cfg)
    throw new CliError(authFailureMessage(res.status, info, cfg), EXIT.AUTH, { code: 'auth_failed' })
  }
  if (!res.ok) {
    const info = await readApiError(res, cfg)
    const codePart = info.code ? ` [${info.code}]` : ''
    const msgPart = info.message ? `: ${info.message}` : ''
    throw new CliError(`upstream API error (HTTP ${res.status}${codePart}) from ${context}${msgPart}`, EXIT.API, { code: 'upstream_http' })
  }
  let text
  try {
    text = await res.text()
  } catch (err) {
    throw classifyFetchError(err, cfg, context)
  }
  let body
  try {
    body = JSON.parse(text)
  } catch {
    throw new CliError(`${context} returned non-JSON content (HTTP ${res.status}); cannot safely parse audit page`, EXIT.API, { code: 'bad_json' })
  }
  if (!isPlainObject(body) || !Array.isArray(body.logs)) {
    throw new CliError(`${context} returned an unexpected shape (expected {"logs":[...]})`, EXIT.API, { code: 'bad_shape' })
  }
  return body.logs
}

function cleanVersion(value) {
  if (typeof value !== 'string') return ''
  const v = value.trim()
  if (!v || v.length > 64 || /[\u0000-\u001f\u007f]/.test(v)) return ''
  return v
}

async function probeProductVersion(cfg) {
  if (cfg.productVersion) return { value: cfg.productVersion, source: 'option_or_env' }
  if (cfg.noHealthz) return { value: 'unknown', source: 'disabled' }
  try {
    const res = await fetch(`${cfg.base}/healthz`, {
      method: 'GET',
      headers: buildRequestHeaders(cfg, { auth: false }),
      redirect: 'manual',
      signal: AbortSignal.timeout(Math.min(cfg.timeoutMs, 5000)),
    })
    if (res.status !== 200) {
      try {
        await res.body?.cancel()
      } catch {}
      return { value: 'unknown', source: `healthz_http_${res.status}` }
    }
    const text = await readResponseText(res, 8192)
    let body
    try {
      body = JSON.parse(text)
    } catch {
      return { value: 'unknown', source: 'healthz_non_json' }
    }
    const v = isPlainObject(body) ? cleanVersion(body.version) : ''
    return v ? { value: v, source: 'healthz' } : { value: 'unknown', source: 'healthz_no_version' }
  } catch {
    return { value: 'unknown', source: 'healthz_error' }
  }
}

// ---------------------------------------------------------------------------
// Fetch + paginate
// ---------------------------------------------------------------------------

function rowMatchesFilters(row, item, filter) {
  const ts = parseSourceTimestamp(row.created_at)
  if (!ts) {
    throw new MappingError(`audit row ${item.idStr}: missing/invalid created_at (RFC 3339 required)`, { rowId: item.idStr })
  }
  if (filter.sinceMs !== null && ts.ms < filter.sinceMs) return false
  if (filter.untilMs !== null && ts.ms >= filter.untilMs) return false
  if (filter.action) {
    const action = cleanSourceString(row.action)
    if (filter.action.endsWith('.')) {
      if (!action.startsWith(filter.action)) return false
    } else if (action !== filter.action) return false
  }
  if (filter.actorId !== null) {
    const actor = canonicalRecordId(row.actor_id)
    if (actor !== filter.actorId) return false
  }
  if (filter.via) {
    const via = cleanSourceString(row.via).toLowerCase()
    if (via !== filter.via.toLowerCase()) return false
  }
  return true
}

export async function fetchAuditRows(cfg) {
  const filter = { sinceMs: cfg.sinceMs, untilMs: cfg.untilMs, action: cfg.action, actorId: cfg.actorId, via: cfg.via }
  const accepted = []
  const seenIds = new Set()
  let before = null
  let pages = 0
  let rawFetched = 0
  let filteredOut = 0
  let limitReached = false
  let exhausted = false
  const maxPages = 100000

  while (true) {
    if (pages >= maxPages) {
      throw new CliError(`pagination safety limit (${maxPages} pages) reached; aborting`, EXIT.API, { code: 'pagination_limit' })
    }
    const params = new URLSearchParams()
    if (cfg.sinceMs !== null) params.set('since', formatRfc3339(cfg.sinceMs))
    if (cfg.untilMs !== null) params.set('until', formatRfc3339(cfg.untilMs))
    if (cfg.action) params.set('action', cfg.action)
    if (cfg.actorId !== null) params.set('actor', cfg.actorId)
    if (cfg.via) params.set('via', cfg.via)
    if (cfg.q) params.set('q', cfg.q)
    if (before !== null) params.set('before', before)
    params.set('limit', String(cfg.pageSize))

    const page = await fetchAuditPage(cfg, params)
    pages++
    if (page.length === 0) {
      exhausted = true
      break
    }
    rawFetched += page.length

    const pageItems = []
    let minIdBig = null
    for (const [index, row] of page.entries()) {
      if (!isPlainObject(row)) {
        throw new CliError(`page ${pages} row ${index} is not a JSON object; aborting`, EXIT.API, { code: 'bad_row' })
      }
      const idStr = canonicalRecordId(row.id)
      if (!idStr) {
        throw new CliError(`page ${pages} row ${index}: missing/invalid id; aborting to avoid an unstable chain`, EXIT.API, { code: 'bad_row' })
      }
      if (seenIds.has(idStr)) {
        throw new CliError(`duplicate audit id ${idStr} across pages; aborting to avoid a corrupt or incomplete export`, EXIT.API, { code: 'duplicate_id' })
      }
      seenIds.add(idStr)
      const idBig = BigInt(idStr)
      if (minIdBig === null || idBig < minIdBig) minIdBig = idBig
      pageItems.push({ row, idStr, idBig })
    }

    if (before !== null && minIdBig >= BigInt(before)) {
      throw new CliError(
        `pagination did not advance (before=${before}, page min id=${minIdBig}); upstream may be ignoring before or source data changed during export`,
        EXIT.API,
        { code: 'pagination_stalled' },
      )
    }

    for (const item of pageItems) {
      if (!rowMatchesFilters(item.row, item, filter)) {
        filteredOut++
        continue
      }
      accepted.push(item)
      if (cfg.limit !== null && accepted.length >= cfg.limit) {
        limitReached = true
        break
      }
    }
    if (limitReached) break

    if (page.length < cfg.pageSize) {
      exhausted = true
      break
    }
    if (minIdBig <= 0n) {
      throw new CliError(
        `page ${pages} ends at audit id ${minIdBig}, which cannot be used as a dsh-ee "before" cursor; aborting (use --since/--until or fix source ids)`,
        EXIT.API,
        { code: 'bad_cursor' },
      )
    }
    before = minIdBig.toString()
  }

  if (accepted.length === 0) {
    const detail =
      rawFetched === 0
        ? 'GET /api/admin/audit returned zero rows for the requested window/filters'
        : `fetched ${rawFetched} row(s), but none matched the requested window/filters after local safety filtering`
    throw new CliError(`no audit records to export: ${detail}; no pack was written`, EXIT.EMPTY, { code: 'empty' })
  }

  // Chronological order for the chain; deterministic tie-break by source id.
  accepted.sort((a, b) => {
    const ta = parseSourceTimestamp(a.row.created_at).ms
    const tb = parseSourceTimestamp(b.row.created_at).ms
    if (ta !== tb) return ta - tb
    return a.idBig < b.idBig ? -1 : a.idBig > b.idBig ? 1 : 0
  })

  return { items: accepted, pages, rawFetched, filteredOut, limitReached, exhausted }
}

// ---------------------------------------------------------------------------
// Limitations
// ---------------------------------------------------------------------------

function authLimitation(cfg) {
  const mode =
    cfg.authMode === 'cookie+bearer'
      ? 'web session cookie (dsh_ee_session) plus an Authorization: Bearer header'
      : cfg.authMode === 'cookie'
        ? 'web session cookie (dsh_ee_session)'
        : cfg.authMode === 'bearer'
          ? 'Authorization: Bearer token'
          : 'no credential (unauthenticated request)'
  return (
    `AUTH MODE: this export used ${mode}; credential values are never stored in the pack or logs. ` +
    'dsh-ee main registers GET /api/admin/audit as a web-session route (requireUser + audit.view) and does not accept Authorization: Bearer on that route (verified against commit 8036b15, 2026-11-25); Bearer only works with a gateway/fork/newer deployment that accepts it.'
  )
}

function buildLimitations(agg, cfg, ctx) {
  const L = [...cfg.customLimitations]
  L.push(
    'NOT A CERTIFICATION: this pack is an evidence artifact, not a 等保测评 conclusion, ISO 27001 certification, SOC 2 report, or legal opinion; it does not establish compliance and must be reviewed by the assessment team.',
  )
  L.push(authLimitation(cfg))
  if (ctx.signing.mode === 'ephemeral') {
    L.push(
      'SIGNING KEY: an ephemeral Ed25519 key pair was generated in memory for this run and was not persisted; the public key is embedded only for offline verification. Production exports MUST use --signing-key (DSH_EE_AUDIT_SIGNING_KEY) with protected key custody, and verifiers must pin the trusted public key out of band.',
    )
  } else {
    L.push(
      'SIGNING KEY: signed with the persistent key supplied via --signing-key/DSH_EE_AUDIT_SIGNING_KEY; the public key is embedded for offline verification, and production verifiers must still pin the trusted public key out of band and protect the private key.',
    )
  }
  L.push(
    'SCOPE: source is dsh-ee control-plane audit_logs read via GET /api/admin/audit only. DSH host approval/session events, endpoint/EDR telemetry, network logs, application data, and organisational/HR/physical controls are not included in this export.',
  )
  L.push(
    'EXPORT-TIME INTEGRITY ONLY: the SHA-256 event chain and Ed25519 signature were computed at export time and prove only that this pack has not changed since export. They do not prove that source records were authentic, complete, or unaltered in the dsh-ee database.',
  )
  L.push(
    'SOURCE GAPS: dsh-ee audit_logs has no explicit outcome column, no request_id/trace_id, no source-side hash chain/HMAC/WORM/external anchor, no retention field, and audit writes fail open (only logged) while POST /api/local/audit is a weak-reporting local-extension call; missing events and unprovable causality are possible. Monitor audit-write failures and retain DB backups.',
  )
  L.push(
    `OUTCOME DERIVATION: result.status is collector-derived, not a source fact. In this export ${agg.outcomeSuccess} event(s) were derived success, ${agg.outcomeFailure} failure, ${agg.outcomeDenied} denied, ${agg.outcomeUnknown} unknown. "unknown" (${agg.outcomeUnknown}) means dsh-ee recorded no outcome evidence and MUST NOT be read as success.`,
  )
  L.push(
    'DERIVED FIELDS: action.category, outcome, approval mapping, principal type/authMethod, resource.type, source.component, and controlCoverage are collector-derived from action names/fields per schema/source-field-mapping.yaml; reviewer must confirm them. Unmapped actions fall back to category "other".',
  )
  if (agg.categoryOther > 0) {
    L.push(
      `ACTION CATALOG: ${agg.categoryOther} event(s) have an action not covered by schema/source-field-mapping.yaml actionCategories and were mapped to category "other"; review them before relying on control coverage.`,
    )
  }
  if (agg.viaUnknown > 0) {
    L.push(
      `VIA UNKNOWN: ${agg.viaUnknown} event(s) had a missing or unrecognized via value; principal.type/id fell back to actor_id/token_id/client without guessing a channel. Treat those principal channels as unverified.`,
    )
  }
  if (agg.anonymousPrincipal > 0 || agg.principalPlaceholder > 0) {
    L.push(
      `ANONYMOUS/PLACEHOLDER PRINCIPALS: ${agg.anonymousPrincipal} event(s) had no actor_id (e.g., failed logins, system jobs, some token/service actions) and ${agg.principalPlaceholder} used a documented placeholder id such as "anonymous", "system", "service:token:<id>", "agent:anonymous", or "local:unrecorded"; these placeholders are not verified human identities.`,
    )
  }
  const missing = []
  if (agg.actorNameMissing > 0) missing.push(`actor_name missing in ${agg.actorNameMissing}`)
  if (agg.displayNameMissing > 0) missing.push(`actor_display_name missing in ${agg.displayNameMissing}`)
  if (agg.departmentMissing > 0) missing.push(`actor_department missing in ${agg.departmentMissing}`)
  if (agg.ipMissing > 0) missing.push(`ip missing in ${agg.ipMissing}`)
  if (agg.clientMissing > 0) missing.push(`client missing in ${agg.clientMissing}`)
  if (agg.targetMissing > 0) missing.push(`target missing in ${agg.targetMissing} (resource omitted)`)
  if (agg.tokenIdMissing > 0) missing.push(`token_id absent in ${agg.tokenIdMissing}`)
  if (agg.tokenOrAgentWithoutTokenId > 0) missing.push(`${agg.tokenOrAgentWithoutTokenId} token/agent event(s) lacked token_id`)
  if (agg.detailEmpty > 0) missing.push(`detail absent/empty in ${agg.detailEmpty}`)
  if (agg.detailNonObject > 0) missing.push(`detail was not an object in ${agg.detailNonObject}`)
  if (agg.toolPlaceholder > 0) missing.push(`tool name was unavailable for ${agg.toolPlaceholder} event(s) and used a documented placeholder`)
  if (missing.length > 0) {
    L.push(`SOURCE FIELD GAPS: ${missing.join('; ')}. No missing source value was fabricated; omitted fields are absent in the events.`)
  }
  L.push(
    `DETAIL REDACTION: detail is allowlist-filtered (kept ${agg.detailFieldsKept} of ${agg.detailFieldsTotal} field(s) across ${agg.total} record(s)); ${agg.detailFieldsDropped} non-allowlisted field(s) in ${agg.detailRecordsWithDrops} record(s) were omitted, along with ${agg.detailValuesDropped} allowlisted field(s) whose value was null/invalid/oversized. Dropped field names/values are never copied into this pack. Free-text notes/reasons and raw arguments are not included; target and IP are retained as recorded and must be handled as confidential.`,
  )
  L.push(
    'SOURCE TRUNCATION: dsh-ee truncates actor_name 64, target 255, ip 64 and client 128 runes at write time; overlong values are permanently lost before export.',
  )
  L.push(
    'QUERY-TIME JOIN VALUES: actor_display_name and actor_department are read from the users table at query time and may not reflect the values at event time.',
  )
  L.push(
    'IP CAVEAT: sourceIp is recorded as observed by dsh-ee; with a loopback/private peer dsh-ee takes the last X-Forwarded-For hop, so reverse-proxy misconfiguration can record the proxy IP. sourceIp is not independently validated by this collector.',
  )
  L.push(
    'CLOCK TRUST: timestamps rely on source and collector host clocks/NTP and are normalized to UTC RFC 3339 at millisecond precision (sub-millisecond source precision is truncated). No independent time attestation is included.',
  )
  if (cfg.plaintextHttp) {
    L.push('TRANSPORT: --base-url used plaintext HTTP to a non-loopback host; credentials and audit records may have been exposed in transit. Use HTTPS for production exports.')
  }
  if (!cfg.orgNameExplicit || !cfg.tenantIdExplicit || !cfg.environmentExplicit) {
    L.push(
      `ORG METADATA DEFAULTS: organization/tenant/environment metadata was not fully supplied on the command line or env; placeholders are used (environment default is the conservative "production"). Correct these metadata fields before relying on the pack.`,
    )
  }
  if (ctx.versionSource === 'unknown' || ctx.versionSource.startsWith('healthz_') || ctx.versionSource === 'disabled') {
    L.push(
      `PRODUCT VERSION UNKNOWN: dsh-ee productVersion could not be determined (${ctx.versionSource}) and no --product-version was supplied; source.productVersion is recorded as "unknown". Record the deployed version from dsh-ee version/healthz.`,
    )
  }
  if (!cfg.hostLabel || cfg.hostLabel === cfg.baseHost) {
    L.push('HOST LABEL: scope.hosts uses the base URL host; set --host-label if the audited host has a different canonical label.')
  }
  const filters = []
  if (cfg.sinceMs !== null) filters.push(`since=${formatRfc3339(cfg.sinceMs)}`)
  if (cfg.untilMs !== null) filters.push(`until=${formatRfc3339(cfg.untilMs)}`)
  if (cfg.action) filters.push(`action=${cfg.action}`)
  if (cfg.actorId !== null) filters.push(`actor=${cfg.actorId}`)
  if (cfg.via) filters.push(`via=${cfg.via}`)
  if (cfg.q) filters.push(`q=${cfg.q}`)
  if (cfg.limit !== null) filters.push(`limit=${cfg.limit}`)
  if (filters.length > 0) {
    L.push(
      `FILTERS: server-side/local filter parameters were ${filters.join('; ')}. The exported events are only the matching subset; other audit records may exist outside the window/filters.`,
    )
  }
  if (cfg.limit !== null && ctx.limitReached) {
    L.push(
      `LIMIT: export was capped at --limit ${cfg.limit} newest matching records; older matching records may exist and are not included. Completeness cannot be claimed from this pack alone.`,
    )
  }
  if (ctx.signing.mode === 'persistent' && ctx.signing.keyPath) {
    L.push(`SIGNING KEY FILE: private key was read from a local file path (not persisted in the pack); protect it and rotate per org key policy.`)
  }
  L.push(
    'DATA HANDLING: this pack contains audit records (usernames, IPs, targets, identifiers) from the configured dsh-ee instance; handle it per its classification, do not publish it, and apply the stated retention/disposal policy.',
  )
  L.push(
    'CONTROL COVERAGE: controlCoverage is a collector-proposed mapping from event categories to control IDs; it is not an assessment conclusion and must be reviewed against the organisation scope/SoA.',
  )
  return [...new Set(L)]
}

// ---------------------------------------------------------------------------
// Pack + export writing
// ---------------------------------------------------------------------------

function quoteShellPath(p) {
  return /\s/.test(p) ? `"${p.replace(/"/g, '\\"')}"` : p
}

function buildReadme({ cfg, pack, limitations, chain, eventCount, verifyPath }) {
  const keyMode =
    cfg.signing.mode === 'ephemeral'
      ? 'ephemeral in-memory key; production must pin a trusted key'
      : 'persistent key; production must pin the trusted public key out of band'
  const outQ = quoteShellPath(cfg.outDisplay)
  const lines = [
    'DSH / dsh-ee audit evidence export (audit-evidence-pack 0.1.0)',
    '',
    'Package contents (this directory):',
    '  manifest.json   Signed evidence pack (schema: audit-evidence-pack 0.1.0)',
    '  events.jsonl    One normalized evidence event per line (same order as manifest.events)',
    '  README.txt      This file',
    '  SHA256SUMS      Run: sha256sum -c SHA256SUMS',
    '',
    'Source: dsh-ee GET /api/admin/audit (control-plane audit_logs; normalized evidence events)',
    `Export time (UTC): ${pack.generatedAt}`,
    `Pack ID: ${pack.packId}`,
    `Events: ${eventCount}`,
    `Auth mode: ${cfg.authMode} (credential values are never stored in this package)`,
    '',
    'Verification (run from the enterprise MVP root):',
    `  node scripts/verify-pack.mjs ${verifyPath}`,
    `  (cd ${outQ} && sha256sum -c SHA256SUMS)`,
    '',
    'Chain and signature:',
    `  chainId : ${chain.chainId}`,
    `  headHash: ${chain.headHash}`,
    `  signature: Ed25519 (keyId ${pack.integrity.signature.keyId}; ${keyMode})`,
    '',
    'WARNING: NOT A CERTIFICATION. The hash chain and signature were computed at export time',
    'and only prove that this pack has not changed since export; they do not prove source',
    'records were authentic, complete, or unaltered in the database. Derived result.status',
    'values marked "unknown" must not be read as success. Handle per classification; do not',
    'publish this package.',
    '',
    'Limitations (full machine-readable list in manifest.json):',
    ...limitations.map((l) => `  - ${l}`),
    '',
  ]
  return lines.join('\n')
}

function writeExport({ cfg, pack, manifestText, eventsJsonl, readmeTxt, sumsText }) {
  try {
    mkdirSync(cfg.outAbs, { recursive: true })
    writeFileSync(join(cfg.outAbs, 'events.jsonl'), eventsJsonl, 'utf8')
    writeFileSync(join(cfg.outAbs, 'README.txt'), readmeTxt, 'utf8')
    writeFileSync(join(cfg.outAbs, 'manifest.json'), manifestText, 'utf8')
    writeFileSync(join(cfg.outAbs, 'SHA256SUMS'), sumsText, 'utf8')
  } catch (err) {
    throw new CliError(`failed to write export files to ${cfg.outAbs}: ${err.message}`, EXIT.ERROR, { code: 'write_failed' })
  }
}

export async function runExport(cfg) {
  const catalog = loadActionCatalog()
  const fetched = await fetchAuditRows(cfg)
  const version = await probeProductVersion(cfg)
  const productVersion = version.value

  const { items } = fetched
  const minTs = parseSourceTimestamp(items[0].row.created_at).ms
  const maxTs = parseSourceTimestamp(items[items.length - 1].row.created_at).ms
  const periodFromMs = cfg.sinceMs !== null ? cfg.sinceMs : minTs
  const periodToMs = cfg.untilMs !== null ? cfg.untilMs : Math.max(cfg.generatedAtMs, maxTs)
  // Defensive: keep the window valid even if source clocks are ahead of the export clock.
  const safeFromMs = Math.min(periodFromMs, minTs)
  const safeToMs = Math.max(periodToMs, maxTs)
  const retainUntilMs = safeToMs + cfg.retentionDays * 86400000
  const retention = {
    class: 'audit-evidence',
    retainUntil: formatRfc3339(retainUntilMs),
    legalHold: cfg.legalHold,
  }

  const events = []
  const diags = []
  for (const [index, item] of items.entries()) {
    try {
      const { event, diag } = normalizeAuditRow(item.row, {
        catalog,
        generatedAt: cfg.generatedAt,
        productVersion,
        retention,
        rowIndex: index,
      })
      events.push(event)
      diags.push(diag)
    } catch (err) {
      if (err instanceof MappingError) {
        throw new CliError(`source record could not be mapped: ${err.message}`, EXIT.API, { code: 'mapping_error' })
      }
      throw err
    }
  }
  const agg = aggregateDiagnostics(diags)

  const chainId = `chain-${cfg.packId.replace(/^ep_/, '')}`.slice(0, 64)
  const chain = chainEvents(events, { chainId })
  const controlCoverage = buildControlCoverage(events)
  if (controlCoverage.length === 0) {
    throw new CliError('could not derive any controlCoverage entries for the exported events', EXIT.ERROR, { code: 'coverage_failed' })
  }

  const limitations = buildLimitations(agg, cfg, {
    signing: cfg.signing,
    versionSource: version.source,
    limitReached: fetched.limitReached,
  })

  const verifyPath = quoteShellPath(`${cfg.outDisplay === '.' ? '' : `${cfg.outDisplay}/`}manifest.json`)
  const eventsJsonl = events.map((e) => JSON.stringify(e)).join('\n') + '\n'

  const organization = {
    name: cfg.orgName,
    tenantId: cfg.tenantId,
    environment: cfg.environment,
  }
  if (cfg.contact) organization.contact = cfg.contact

  const filtersText = []
  if (cfg.sinceMs !== null) filtersText.push(`since=${formatRfc3339(cfg.sinceMs)}`)
  if (cfg.untilMs !== null) filtersText.push(`until=${formatRfc3339(cfg.untilMs)}`)
  if (cfg.action) filtersText.push(`action=${cfg.action}`)
  if (cfg.actorId !== null) filtersText.push(`actor=${cfg.actorId}`)
  if (cfg.via) filtersText.push(`via=${cfg.via}`)
  if (cfg.q) filtersText.push(`q=${cfg.q}`)
  if (cfg.limit !== null) filtersText.push(`limit=${cfg.limit}`)
  const filterSummary = filtersText.length > 0 ? filtersText.join(', ') : 'none'

  const pack = {
    schemaVersion: '0.1.0',
    packType: 'audit-evidence-pack',
    packId: cfg.packId,
    generatedAt: cfg.generatedAt,
    generator: {
      name: GENERATOR_NAME,
      version: TOOL_VERSION,
      runId: cfg.runId,
      ...(cfg.operator ? { operator: cfg.operator } : {}),
      tool: TOOL,
    },
    organization,
    scope: {
      description: `dsh-ee control-plane audit_logs exported from GET /api/admin/audit (auth mode: ${cfg.authMode}; filters: ${filterSummary}); normalized to audit-evidence-pack v0.1.0. Evidence artifact only, not a certification.`,
      systems: ['dsh-ee'],
      hosts: [cfg.hostLabel],
      period: { from: formatRfc3339(safeFromMs), to: formatRfc3339(safeToMs) },
      frameworks: [...DEFAULT_FRAMEWORKS],
      exclusions: [
        'DSH host approval/session events (not collected by this dsh-ee-only export)',
        'network/endpoint telemetry and EDR data',
        'physical, HR, and organisational controls',
        'application data and customer content',
      ],
    },
    classification: cfg.classification,
    export: {
      format: 'jsonl+json',
      packageFormat: 'directory',
      encoding: 'UTF-8',
      compression: 'none',
      redaction: {
        applied: true,
        profile: 'default-v1',
        rules: [...REDACTION_RULES],
      },
      files: [],
    },
    retention: {
      policyId: 'ret-audit-evidence-v1',
      class: 'audit-evidence',
      retentionDays: cfg.retentionDays,
      retainUntil: retention.retainUntil,
      legalHold: cfg.legalHold,
      basis: [...RETENTION_BASIS],
      disposalMethod: DISPOSAL_METHOD,
    },
    integrity: {
      chain,
      signature: null, // filled by signPack
      verification: {
        command: `node scripts/verify-pack.mjs ${verifyPath}`,
        notes:
          'verify-pack.mjs re-validates the schema, event hash chain, Ed25519 signature, export file hashes and SHA256SUMS; it does not prove source authenticity or completeness.',
      },
    },
    events,
    controlCoverage,
    limitations,
  }

  // README.txt is an export file, so its hash must be in export.files before signing.
  const readmePreview = buildReadme({
    cfg,
    pack: { ...pack, integrity: { ...pack.integrity, signature: { keyId: cfg.signing.keyId } } },
    limitations,
    chain,
    eventCount: events.length,
    verifyPath,
  })
  pack.export.files = [
    { path: 'events.jsonl', role: 'events', sha256: sha256Hex(eventsJsonl), bytes: Buffer.byteLength(eventsJsonl, 'utf8') },
    { path: 'README.txt', role: 'readme', sha256: sha256Hex(readmePreview), bytes: Buffer.byteLength(readmePreview, 'utf8') },
  ]

  const signed = signPack(pack, cfg.signing.privateKeyPem, { keyId: cfg.signing.keyId, signedAt: cfg.generatedAt })
  // Rebuild README from the signed pack (key mode is the only signature-dependent text).
  const readmeTxt = buildReadme({ cfg, pack: signed, limitations, chain, eventCount: events.length, verifyPath })
  // README text does not contain signature value/publicKeyPem, so the preview hash equals the final hash.
  if (sha256Hex(readmeTxt) !== pack.export.files[1].sha256) {
    throw new CliError('internal error: README.txt hash changed between preview and final build', EXIT.ERROR, { code: 'readme_hash' })
  }

  const manifestText = JSON.stringify(signed, null, 2) + '\n'
  const sumsText =
    [
      `${sha256Hex(manifestText)}  manifest.json`,
      `${sha256Hex(eventsJsonl)}  events.jsonl`,
      `${sha256Hex(readmeTxt)}  README.txt`,
    ].join('\n') + '\n'

  writeExport({ cfg, pack: signed, manifestText, eventsJsonl, readmeTxt, sumsText })

  const verification = verifyPack({ packPath: join(cfg.outAbs, 'manifest.json'), exportDir: cfg.outAbs })
  if (!verification.ok) {
    throw new CliError(`post-write verification failed:\n${verification.errors.join('\n')}`, EXIT.ERROR, { code: 'verify_failed' })
  }

  return {
    pack: signed,
    verification,
    fetched,
    agg,
    version,
    paths: {
      outDir: cfg.outAbs,
      manifest: join(cfg.outAbs, 'manifest.json'),
      events: join(cfg.outAbs, 'events.jsonl'),
      readme: join(cfg.outAbs, 'README.txt'),
      sums: join(cfg.outAbs, 'SHA256SUMS'),
    },
  }
}

// ---------------------------------------------------------------------------
// Output + main
// ---------------------------------------------------------------------------

function printSummary(cfg, result) {
  const { pack, verification, fetched, version } = result
  const lines = [
    'audit-export: OK',
    `  out: ${cfg.outAbs}`,
    `  source: ${cfg.base}/api/admin/audit (auth mode: ${cfg.authMode})`,
    `  pages: ${fetched.pages}; rows fetched: ${fetched.rawFetched}; exported: ${pack.events.length}; filtered out: ${fetched.filteredOut}; limit reached: ${fetched.limitReached ? 'yes' : 'no'}`,
    `  productVersion: ${version.value} (${version.source})`,
    `  packId: ${pack.packId}; chainId: ${pack.integrity.chain.chainId}; events: ${pack.integrity.chain.eventCount}`,
    `  headHash: ${pack.integrity.chain.headHash}`,
    `  signature: Ed25519 keyId=${pack.integrity.signature.keyId} (${cfg.signing.mode})`,
    `  verification: ${verification.ok ? 'PASS' : 'FAIL'} (schema, chain, signature, export files, SHA256SUMS)`,
    'RESULT: PASS',
  ]
  console.log(lines.join('\n'))
}

function collectSecretsForRedaction(opts) {
  const secrets = []
  if (opts?.token !== undefined) secrets.push(String(opts.token))
  if (opts?.cookie !== undefined) secrets.push(String(opts.cookie))
  for (const name of ['DSH_EE_TOKEN', 'DSH_EE_COOKIE']) {
    if (process.env[name]) secrets.push(process.env[name])
  }
  return secrets.filter((s) => s && s.length > 0)
}

export async function main(argv = process.argv.slice(2)) {
  let parsed
  try {
    parsed = parseArgv(argv)
    if (parsed.help) {
      process.stdout.write(USAGE)
      return EXIT.OK
    }
    if (parsed.version) {
      process.stdout.write(`${TOOL_VERSION}\n`)
      return EXIT.OK
    }
    const cfg = resolveConfig(parsed.opts)
    if (cfg.plaintextHttp) {
      console.error('audit-export: WARNING: plaintext HTTP to a non-loopback host; credentials/audit data may be exposed in transit.')
    }
    const result = await runExport(cfg)
    printSummary(cfg, result)
    return EXIT.OK
  } catch (err) {
    const secrets = collectSecretsForRedaction(parsed?.opts)
    const redact = (s) => {
      let out = String(s ?? '')
      for (const secret of secrets) out = out.split(secret).join('[REDACTED]')
      return out
    }
    if (err instanceof CliError) {
      console.error(`audit-export: ERROR [${err.code}]: ${redact(err.message)}`)
      return err.exitCode
    }
    if (err instanceof MappingError) {
      console.error(`audit-export: ERROR [mapping_error]: ${redact(err.message)}`)
      return EXIT.API
    }
    console.error(`audit-export: ERROR [internal]: ${redact(err?.message ?? String(err))}`)
    return EXIT.ERROR
  }
}

const IS_MAIN = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (IS_MAIN) {
  main(process.argv.slice(2)).then((code) => process.exit(code))
}
