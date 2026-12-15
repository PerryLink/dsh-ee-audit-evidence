/**
 * Strict mapping: one dsh-ee `audit_logs` row (GET /api/admin/audit) -> one
 * normalized evidence event for schema/audit-evidence-pack.schema.json (v0.1.0).
 *
 * Design rules (see schema/source-field-mapping.yaml and docs/field-mapping.md):
 *   - Never invent source facts. Missing/ambiguous fields are omitted where the
 *     schema allows it, or represented by documented placeholders ("anonymous",
 *     "unknown", "unrecorded") and counted in diagnostics for `limitations`.
 *   - `detail` is copied through a narrow allowlist only; no raw/free-text data,
 *     tokens, passwords, cookies, or arguments are ever copied.
 *   - `result.status` is derived (dsh-ee has no outcome column). Unknown is the
 *     default and must never be read as success.
 *   - Action categories come from schema/source-field-mapping.yaml, with
 *     longest-prefix matching and exact overrides; unmapped actions -> "other".
 */

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseYamlFile } from './mini-yaml.mjs'

export const ENTERPRISE_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
export const SOURCE_MAPPING_PATH = join(ENTERPRISE_ROOT, 'schema', 'source-field-mapping.yaml')

export const ACTION_VERB_RE = /^[a-z][a-z0-9_.:/-]*$/
export const EVENT_ID_RE = /^ev_[a-z0-9][a-z0-9_-]{7,63}$/

/**
 * Allowlisted `detail` keys with their accepted JSON types. Everything else is
 * dropped and only counted (never echoed) in `limitations`.
 */
export const DETAIL_ALLOWLIST = Object.freeze({
  tool: 'string',
  ok: 'boolean',
  duration_ms: 'int',
  code: 'string',
  version: 'string',
  harness: 'string',
  reported: 'string',
  package: 'string',
  role: 'string',
  roles: 'string-list',
  enabled: 'boolean',
  status: 'string',
  via: 'string',
  source: 'string',
  provider: 'string',
  mode: 'string',
  op: 'string',
  count: 'int',
  size: 'int',
  rows: 'int',
})

export const DEFAULT_DETAIL_ALLOWLIST = Object.keys(DETAIL_ALLOWLIST)

/** Column `via` values seen in dsh-ee main; `user` is tolerated as a legacy alias. */
export const KNOWN_VIA = Object.freeze(['web', 'user', 'token', 'agent', 'system', 'cli', 'client_credentials'])

const AUTH_SOURCE_TO_METHOD = Object.freeze({ local: 'password', ldap: 'ldap', oidc: 'oidc' })
const DETAIL_VIA_TO_METHOD = Object.freeze({ oidc: 'oidc', password: 'password', ldap: 'ldap', token: 'token' })

const RESOURCE_TYPE_RULES = [
  ['npm_token.', 'npm-token'],
  ['dsh_release.', 'dsh-release'],
  ['signing_key.', 'signing-key'],
  ['change_request.', 'change-request'],
  ['dingtalk_chat.', 'dingtalk-chat'],
  ['feishu_chat.', 'feishu-chat'],
  ['app_data.', 'app-data'],
  ['permission.', 'permission'],
  ['connection.', 'connection'],
  ['settings.', 'setting'],
  ['upstream.', 'upstream'],
  ['provider.', 'provider'],
  ['package.', 'package'],
  ['review.', 'review-target'],
  ['access.', 'access-request'],
  ['device.', 'device'],
  ['client.', 'api-client'],
  ['admin.', 'admin-recovery'],
  ['brand.', 'brand'],
  ['embed.', 'embed-app'],
  ['model.', 'model'],
  ['local.', 'local-extension'],
  ['runtime.', 'runtime'],
  ['files.', 'file'],
  ['token.', 'token'],
  ['asset.', 'asset'],
  ['data.', 'data'],
  ['role.', 'role'],
  ['menu.', 'menu'],
  ['user.', 'user'],
  ['auth.', 'user'],
  ['connect.', 'connect-package'],
  ['ldap.', 'ldap-config'],
  ['oidc.', 'oidc-config'],
  ['key.', 'api-key'],
  ['app.', 'app'],
  ['kb.', 'knowledge-base'],
  ['field.', 'field'],
  ['rule.', 'rule'],
  ['feedback.', 'feedback'],
].sort((a, b) => b[0].length - a[0].length)

const RESOURCE_TYPE_OVERRIDES = Object.freeze({
  'local.call': 'local-extension',
  'connection.tool': 'connection-tool',
  'review.approve': 'review-target',
  'review.reject': 'review-target',
})

/**
 * Actions that the dsh-ee source only writes after an operation/decision
 * completed, so the action name itself is evidence of success. Everything else
 * without an explicit failure/deny marker stays "unknown".
 */
export const KNOWN_SUCCESS_ACTIONS = Object.freeze([
  'auth.login', // failures are logged as auth.login_failed
  'auth.password_change', // logged after the hash update succeeds
  'review.approve',
  'access.request_approve',
  'connection.request_approve',
])

const APPROVAL_ACTION_RE = /^(?:review\.(approve|reject)|(?:access|connection)\.request_(approve|reject))$/

export class MappingError extends Error {
  constructor(message, { rowId = null, rowIndex = null } = {}) {
    super(message)
    this.name = 'MappingError'
    this.code = 'mapping_error'
    this.rowId = rowId
    this.rowIndex = rowIndex
  }
}

// ---------------------------------------------------------------------------
// Basic helpers
// ---------------------------------------------------------------------------

export function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

export function cleanSourceString(v) {
  return typeof v === 'string' ? v.trim() : ''
}

function hasControlChars(s) {
  return /[\u0000-\u001f\u007f]/.test(s)
}

/**
 * UTC RFC 3339 with millisecond precision; strips ".000" for readability.
 * Sub-millisecond source precision is truncated (documented in limitations).
 */
export function formatRfc3339(ms) {
  const iso = new Date(ms).toISOString()
  return iso.endsWith('.000Z') ? `${iso.slice(0, -5)}Z` : iso
}

function daysInMonth(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate()
}

const RFC3339_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/
const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/

function parseRfc3339(value, { allowDateOnly = false } = {}) {
  if (typeof value !== 'string') return null
  let s = value.trim()
  if (allowDateOnly && DATE_ONLY_RE.test(s)) s = `${s}T00:00:00Z`
  const m = RFC3339_RE.exec(s)
  if (!m) return null
  const [, y, mo, d, h, mi, sec] = m
  const year = Number(y)
  const month = Number(mo)
  const day = Number(d)
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null
  if (Number(h) > 23 || Number(mi) > 59 || Number(sec) > 59) return null
  const ms = Date.parse(s)
  if (!Number.isFinite(ms)) return null
  return { ms, iso: formatRfc3339(ms) }
}

/** Parse a source `created_at` (RFC 3339; Go time.Time JSON). */
export function parseSourceTimestamp(value) {
  return parseRfc3339(value)
}

/** Parse a CLI `--since`/`--until`/`--export-time` value (RFC 3339 or YYYY-MM-DD UTC). */
export function parseCliTimestamp(value) {
  const parsed = parseRfc3339(value, { allowDateOnly: true })
  return parsed ? parsed.ms : null
}

export function canonicalRecordId(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return String(value)
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) return BigInt(value.trim()).toString()
  return null
}

// ---------------------------------------------------------------------------
// Action catalog
// ---------------------------------------------------------------------------

export function loadActionCatalog(mappingPath = SOURCE_MAPPING_PATH) {
  const doc = parseYamlFile(readFileSync(mappingPath, 'utf8'), mappingPath)
  const rules = (doc?.actionCategories?.rules ?? [])
    .filter((r) => r && typeof r.prefix === 'string' && r.prefix.length > 0 && typeof r.category === 'string')
    .map((r) => ({ prefix: r.prefix, category: r.category }))
    .sort((a, b) => b.prefix.length - a.prefix.length)
  const overrides = new Map()
  for (const o of doc?.actionCategories?.overrides ?? []) {
    if (o && typeof o.action === 'string' && typeof o.category === 'string') overrides.set(o.action, o.category)
  }
  return { rules, overrides, raw: doc?.actionCategories ?? null }
}

/** Map a source action to a schema action category (exact override > longest prefix > "other"). */
export function categoryForAction(action, catalog) {
  if (catalog?.overrides?.has(action)) return catalog.overrides.get(action)
  for (const rule of catalog?.rules ?? []) {
    if (action.startsWith(rule.prefix)) return rule.category
  }
  return 'other'
}

// ---------------------------------------------------------------------------
// Derivation rules
// ---------------------------------------------------------------------------

/** Derive result.status from action naming and (for local.call) detail.ok. */
export function deriveResultStatus(action, detail) {
  if (action === 'local.call') {
    if (isPlainObject(detail) && detail.ok === true) return { status: 'success', basis: 'detail.ok' }
    if (isPlainObject(detail) && detail.ok === false) return { status: 'failure', basis: 'detail.ok' }
    return { status: 'unknown', basis: 'missing_detail_ok' }
  }
  if (/(^|[._-])(failed|failure)(_|$)/.test(action)) return { status: 'failure', basis: 'action_name' }
  if (/(^|[._-])(deny|denied|reject|rejected)(_|$)/.test(action)) return { status: 'denied', basis: 'action_name' }
  if (KNOWN_SUCCESS_ACTIONS.includes(action)) return { status: 'success', basis: 'action_name' }
  if (/(^|[._-])unavailable(_|$)/.test(action)) return { status: 'unavailable', basis: 'action_name' }
  if (/(^|[._-])(cancel|cancelled|canceled)(_|$)/.test(action)) return { status: 'cancelled', basis: 'action_name' }
  return { status: 'unknown', basis: 'no_outcome_column' }
}

export function approvalForAction(action, recordId, principalId, occurredAt) {
  const m = APPROVAL_ACTION_RE.exec(action)
  if (!m) return { required: false, policy: 'not-applicable', decision: 'not-required' }
  const rejected = action.endsWith('_reject') || action.endsWith('.reject')
  return {
    required: true,
    approvalId: `audit:${recordId}`,
    policy: 'not-applicable',
    decision: rejected ? 'rejected' : 'approved',
    decidedBy: principalId,
    decidedAt: occurredAt,
  }
}

function deriveAuthMethod(via, action, detail) {
  if (via === 'token' || via === 'agent') return 'token'
  if (via === 'cli') return 'cli'
  if (via === 'web' || via === 'user') {
    // Only derive login method for authentication actions where the source
    // records the method in detail.source (account auth source) / detail.via.
    if (!action.startsWith('auth.')) return undefined
    const source = isPlainObject(detail) ? cleanSourceString(detail.source) : ''
    if (source && AUTH_SOURCE_TO_METHOD[source]) return AUTH_SOURCE_TO_METHOD[source]
    const viaDetail = isPlainObject(detail) ? cleanSourceString(detail.via).toLowerCase() : ''
    if (viaDetail && DETAIL_VIA_TO_METHOD[viaDetail]) return DETAIL_VIA_TO_METHOD[viaDetail]
  }
  return undefined
}

function derivePrincipal(row, action, via, diag) {
  const actorIdRaw = row.actor_id
  let actorId = null
  if (typeof actorIdRaw === 'number' && Number.isSafeInteger(actorIdRaw) && actorIdRaw >= 0) actorId = String(actorIdRaw)
  else if (typeof actorIdRaw === 'string' && /^\d+$/.test(actorIdRaw.trim())) actorId = BigInt(actorIdRaw.trim()).toString()

  const tokenIdRaw = row.token_id
  let tokenId = null
  if (typeof tokenIdRaw === 'number' && Number.isSafeInteger(tokenIdRaw) && tokenIdRaw >= 0) tokenId = String(tokenIdRaw)
  else if (typeof tokenIdRaw === 'string' && /^\d+$/.test(tokenIdRaw.trim())) tokenId = BigInt(tokenIdRaw.trim()).toString()

  const username = cleanSourceString(row.actor_name)
  const displayName = cleanSourceString(row.actor_display_name)
  const department = cleanSourceString(row.actor_department)
  const ip = cleanSourceString(row.ip)
  const client = cleanSourceString(row.client)

  const effectiveVia = via === 'user' ? 'web' : via

  let type
  let id
  let anonymous = false
  let placeholder = false

  if (effectiveVia === 'agent') {
    type = 'agent'
    if (actorId) id = `user:${actorId}`
    else if (tokenId) id = `agent:token:${tokenId}`
    else if (client) id = `agent:client:${client}`
    else { id = 'agent:anonymous'; anonymous = true; placeholder = true }
  } else if (effectiveVia === 'token') {
    if (actorId) { type = 'user'; id = `user:${actorId}` }
    else if (tokenId) { type = 'service'; id = `service:token:${tokenId}`; anonymous = true }
    else if (client) { type = 'service'; id = `service:client:${client}`; anonymous = true }
    else { type = 'service'; id = 'service:anonymous'; anonymous = true; placeholder = true }
  } else if (effectiveVia === 'web') {
    if (actorId) { type = 'user'; id = `user:${actorId}` }
    else { type = 'unknown'; id = 'anonymous'; anonymous = true; placeholder = true }
  } else if (effectiveVia === 'system') {
    type = 'system'
    id = actorId ? `user:${actorId}` : 'system'
    if (!actorId) anonymous = true
  } else if (effectiveVia === 'cli') {
    type = 'service'
    id = actorId ? `user:${actorId}` : (tokenId ? `service:token:${tokenId}` : 'service:cli')
  } else if (effectiveVia === 'client_credentials') {
    type = 'service'
    if (actorId) id = `user:${actorId}`
    else if (tokenId) id = `service:token:${tokenId}`
    else if (client) id = `service:client:${client}`
    else { id = 'service:anonymous'; anonymous = true; placeholder = true }
  } else {
    // Missing/unknown via: fall back to actor_id only, never guess a channel.
    placeholder = true
    if (actorId) { type = 'user'; id = `user:${actorId}` }
    else if (tokenId) { type = 'service'; id = `service:token:${tokenId}`; anonymous = true }
    else { type = 'unknown'; id = 'anonymous'; anonymous = true }
  }

  const authMethod = deriveAuthMethod(effectiveVia, action, isPlainObject(row.detail) ? row.detail : null)
  const principal = { type, id }
  if (username) principal.username = username
  if (displayName) principal.displayName = displayName
  if (department) principal.department = department
  if (authMethod) principal.authMethod = authMethod
  if (ip) principal.sourceIp = ip
  if (tokenId) principal.tokenId = tokenId
  if (client) principal.client = client

  diag.actorIdMissing = !actorId
  diag.actorNameMissing = !username
  diag.displayNameMissing = !displayName
  diag.departmentMissing = !department
  diag.ipMissing = !ip
  diag.clientMissing = !client
  diag.tokenIdMissing = !tokenId
  diag.anonymousPrincipal = anonymous
  diag.principalPlaceholder = placeholder
  diag.authMethodDerived = Boolean(authMethod)
  return principal
}

// ---------------------------------------------------------------------------
// detail allowlist
// ---------------------------------------------------------------------------

function allowedValue(key, value) {
  const kind = DETAIL_ALLOWLIST[key]
  if (!kind) return { ok: false }
  if (kind === 'boolean') return typeof value === 'boolean' ? { ok: true, value } : { ok: false }
  if (kind === 'int') {
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? { ok: true, value } : { ok: false }
  }
  if (kind === 'string') {
    if (typeof value !== 'string') return { ok: false }
    const s = value.trim()
    if (s === '' || s.length > 128 || hasControlChars(s)) return { ok: false }
    return { ok: true, value: s }
  }
  if (kind === 'string-list') {
    if (!Array.isArray(value) || value.length > 20) return { ok: false }
    const out = []
    for (const item of value) {
      if (typeof item !== 'string') return { ok: false }
      const s = item.trim()
      if (s === '' || s.length > 64 || hasControlChars(s)) return { ok: false }
      out.push(s)
    }
    return { ok: true, value: out }
  }
  return { ok: false }
}

export function filterDetail(detail) {
  const result = { values: {}, total: 0, kept: 0, dropped: 0, droppedValues: 0, isObject: false }
  if (!isPlainObject(detail)) return result
  result.isObject = true
  const keys = Object.keys(detail)
  result.total = keys.length
  for (const key of keys) {
    if (!(key in DETAIL_ALLOWLIST)) {
      result.dropped++
      continue
    }
    const raw = detail[key]
    if (raw === null || raw === undefined) {
      result.droppedValues++
      continue
    }
    const checked = allowedValue(key, raw)
    if (!checked.ok) {
      result.droppedValues++
      continue
    }
    result.values[key] = checked.value
    result.kept++
  }
  return result
}

// ---------------------------------------------------------------------------
// tool / resource
// ---------------------------------------------------------------------------

function deriveTool(row, action, detail, category, via, diag) {
  if (action === 'local.call') {
    const rawTarget = cleanSourceString(row.target)
    const ext = rawTarget.startsWith('local:') ? rawTarget.slice('local:'.length) : ''
    const toolShort = isPlainObject(detail) ? cleanSourceString(detail.tool) : ''
    const version = isPlainObject(detail) ? cleanSourceString(detail.version) : ''
    if (ext || toolShort || rawTarget) {
      const name = ext && toolShort ? `local:${ext}/${toolShort}` : ext ? `local:${ext}` : toolShort ? `local:${toolShort}` : `local:${rawTarget}`
      const tool = { name }
      if (ext) tool.extension = ext
      if (toolShort) tool.target = toolShort
      if (version) tool.version = version
      tool.sandboxMode = 'not-applicable'
      tool.approvalPolicy = 'not-applicable'
      return tool
    }
    diag.toolPlaceholder = true
    return { name: 'local:unrecorded', sandboxMode: 'not-applicable', approvalPolicy: 'not-applicable' }
  }
  if (via === 'agent' && isPlainObject(detail)) {
    const name = cleanSourceString(detail.tool)
    if (name && name.length <= 128 && !hasControlChars(name)) return { name }
  }
  if (category === 'tool_execution') {
    // Schema requires a tool object for tool_execution events. Never invent a
    // tool name silently: use an explicit placeholder and disclose it.
    diag.toolPlaceholder = true
    return { name: 'unrecorded-tool', sandboxMode: 'unknown', approvalPolicy: 'unknown' }
  }
  return null
}

function resourceTypeForAction(action) {
  if (RESOURCE_TYPE_OVERRIDES[action]) return RESOURCE_TYPE_OVERRIDES[action]
  for (const [prefix, type] of RESOURCE_TYPE_RULES) {
    if (action.startsWith(prefix)) return type
  }
  return 'audit-target'
}

function deriveResource(row, action, detail, tool, diag) {
  const target = cleanSourceString(row.target)
  if (action === 'local.call') {
    let id = ''
    if (tool?.extension) id = tool.extension
    else if (target) id = target.startsWith('local:') ? target.slice('local:'.length) : target
    if (id) return { type: 'local-extension', id }
    diag.resourceOmitted = true
    return null
  }
  if (!target) {
    diag.resourceOmitted = true
    return null
  }
  return { type: resourceTypeForAction(action), id: target }
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

function emptyDiag() {
  return {
    via: '',
    viaKnown: true,
    anonymousPrincipal: false,
    principalPlaceholder: false,
    actorIdMissing: false,
    actorNameMissing: false,
    displayNameMissing: false,
    departmentMissing: false,
    ipMissing: false,
    clientMissing: false,
    targetMissing: false,
    tokenIdMissing: false,
    tokenOrAgentWithoutTokenId: false,
    detailEmpty: false,
    detailNonObject: false,
    detailFieldsTotal: 0,
    detailFieldsKept: 0,
    detailFieldsDropped: 0,
    detailValuesDropped: 0,
    detailRecordsWithDrops: false,
    category: 'other',
    categoryOther: false,
    outcomeStatus: 'unknown',
    outcomeBasis: 'none',
    outcomeUnknown: true,
    approvalDecision: 'not-required',
    toolPlaceholder: false,
    resourceOmitted: false,
    authMethodDerived: false,
  }
}

/**
 * Normalize one dsh-ee audit row into an evidence event (no integrity fields yet).
 *
 * @param {object} row raw AuditLog JSON from GET /api/admin/audit
 * @param {object} ctx
 * @param {object} ctx.catalog from loadActionCatalog()
 * @param {string} ctx.generatedAt UTC RFC 3339 export time (recordedAt/collectedAt)
 * @param {string} ctx.productVersion non-empty product version label
 * @param {{class:string, retainUntil:string, legalHold:boolean}} ctx.retention event retention
 * @param {number} [ctx.rowIndex]
 * @returns {{event: object, diag: object}}
 */
export function normalizeAuditRow(row, ctx) {
  const rowIndex = ctx?.rowIndex ?? null
  if (!isPlainObject(row)) throw new MappingError('audit row is not a JSON object', { rowIndex })

  const recordId = canonicalRecordId(row.id)
  if (!recordId) throw new MappingError('audit row has missing/invalid id (required for eventId and recordId)', { rowIndex })

  const action = cleanSourceString(row.action)
  if (!action) throw new MappingError(`audit row ${recordId}: missing action`, { rowId: recordId, rowIndex })
  if (!ACTION_VERB_RE.test(action)) {
    throw new MappingError(`audit row ${recordId}: action "${action}" does not match schema verb pattern`, { rowId: recordId, rowIndex })
  }
  if (action.length > 128) {
    throw new MappingError(`audit row ${recordId}: action is too long (${action.length} chars)`, { rowId: recordId, rowIndex })
  }

  const ts = parseSourceTimestamp(row.created_at)
  if (!ts) throw new MappingError(`audit row ${recordId}: missing/invalid created_at (RFC 3339 required)`, { rowId: recordId, rowIndex })

  const rawVia = cleanSourceString(row.via).toLowerCase()
  const viaKnown = KNOWN_VIA.includes(rawVia)
  const via = rawVia === 'user' ? 'web' : rawVia

  const diag = emptyDiag()
  diag.via = rawVia
  diag.viaKnown = viaKnown
  diag.category = categoryForAction(action, ctx.catalog)
  diag.categoryOther = diag.category === 'other'

  const detail = isPlainObject(row.detail) ? row.detail : null
  const detailKeys = isPlainObject(row.detail) ? Object.keys(row.detail).length : 0
  diag.detailEmpty = detail === null || detailKeys === 0
  diag.detailNonObject = row.detail !== null && row.detail !== undefined && !isPlainObject(row.detail)

  const principal = derivePrincipal(row, action, via, diag)

  const filtered = filterDetail(row.detail)
  diag.detailFieldsTotal = filtered.total
  diag.detailFieldsKept = filtered.kept
  diag.detailFieldsDropped = filtered.dropped
  diag.detailValuesDropped = filtered.droppedValues
  diag.detailRecordsWithDrops = filtered.dropped > 0 || filtered.droppedValues > 0

  const outcome = deriveResultStatus(action, detail)
  diag.outcomeStatus = outcome.status
  diag.outcomeBasis = outcome.basis
  diag.outcomeUnknown = outcome.status === 'unknown'

  const tool = deriveTool(row, action, detail, diag.category, via, diag)
  const resource = deriveResource(row, action, detail, tool, diag)
  diag.targetMissing = !cleanSourceString(row.target)
  diag.tokenOrAgentWithoutTokenId = (via === 'token' || via === 'agent') && !principal.tokenId

  let summary
  if (filtered.isObject) {
    if (filtered.total === 0) {
      summary = 'dsh-ee audit_logs.detail is an empty object; no parameters or secrets are recorded.'
    } else {
      const parts = [
        `dsh-ee audit_logs.detail filtered by allowlist: kept ${filtered.kept} of ${filtered.total} field(s)`,
      ]
      if (filtered.dropped > 0) parts.push(`${filtered.dropped} non-allowlisted field(s) omitted`)
      if (filtered.droppedValues > 0) parts.push(`${filtered.droppedValues} allowlisted field(s) omitted (null/invalid/oversized value)`)
      summary = `${parts.join('; ')}. No tokens, passwords, cookies, raw arguments, or free-text notes are copied.`
      if (action === 'local.call') {
        summary = `Local extension self-reported summary (POST /api/local/audit, weak guarantee); ${summary}`
      }
    }
  } else if (diag.detailNonObject) {
    summary = 'dsh-ee audit_logs.detail was not a JSON object; omitted by the collector (no raw content copied).'
  } else {
    summary = 'dsh-ee audit_logs.detail is empty; no parameters or secrets are recorded.'
  }

  const parameters = {
    redacted: true,
    summary,
    source: 'platform_record',
  }
  if (Object.keys(filtered.values).length > 0) parameters.values = filtered.values

  const result = { status: outcome.status }
  if (action === 'local.call' && isPlainObject(detail)) {
    if (typeof detail.duration_ms === 'number' && Number.isSafeInteger(detail.duration_ms) && detail.duration_ms >= 0) {
      result.durationMs = detail.duration_ms
    }
    const code = cleanSourceString(detail.code)
    if (code && code.length <= 64 && !hasControlChars(code)) result.errorCode = code
  }

  const approval = approvalForAction(action, recordId, principal.id, ts.iso)
  diag.approvalDecision = approval.decision === 'not-required' ? 'not-required' : approval.decision

  const eventId = `ev_ee_audit_${recordId}`
  if (!EVENT_ID_RE.test(eventId)) {
    throw new MappingError(`audit row ${recordId}: derived eventId "${eventId}" violates schema pattern`, { rowId: recordId, rowIndex })
  }
  const component = action === 'local.call' ? 'api/local' : 'api/admin'
  const productVersion = cleanSourceString(ctx?.productVersion) || 'unknown'

  const event = {
    eventId,
    occurredAt: ts.iso,
    recordedAt: ctx.generatedAt,
    principal,
    action: { category: diag.category, verb: action },
    tool,
    parameters,
    result,
    approval,
    ...(resource ? { resource } : {}),
    source: {
      system: 'dsh-ee',
      component,
      productVersion,
      recordType: 'audit_log',
      recordId,
      collectedAt: ctx.generatedAt,
    },
  }
  if (ctx?.retention) {
    event.retention = {
      class: ctx.retention.class,
      retainUntil: ctx.retention.retainUntil,
      legalHold: Boolean(ctx.retention.legalHold),
    }
  } else {
    throw new MappingError('normalizeAuditRow requires ctx.retention', { rowId: recordId, rowIndex })
  }

  return { event, diag }
}

// ---------------------------------------------------------------------------
// Aggregation helpers
// ---------------------------------------------------------------------------

export function aggregateDiagnostics(diags) {
  const agg = {
    total: diags.length,
    viaUnknown: 0,
    viaMissing: 0,
    anonymousPrincipal: 0,
    principalPlaceholder: 0,
    actorIdMissing: 0,
    actorNameMissing: 0,
    displayNameMissing: 0,
    departmentMissing: 0,
    ipMissing: 0,
    clientMissing: 0,
    targetMissing: 0,
    tokenIdMissing: 0,
    tokenOrAgentWithoutTokenId: 0,
    detailEmpty: 0,
    detailNonObject: 0,
    detailFieldsTotal: 0,
    detailFieldsKept: 0,
    detailFieldsDropped: 0,
    detailValuesDropped: 0,
    detailRecordsWithDrops: 0,
    categoryOther: 0,
    outcomeUnknown: 0,
    outcomeSuccess: 0,
    outcomeFailure: 0,
    outcomeDenied: 0,
    outcomeUnavailable: 0,
    outcomeCancelled: 0,
    approvalRequired: 0,
    toolPlaceholder: 0,
    resourceOmitted: 0,
    authMethodDerived: 0,
  }
  for (const d of diags) {
    if (!d.viaKnown) agg.viaUnknown++
    if (!d.via) agg.viaMissing++
    if (d.anonymousPrincipal) agg.anonymousPrincipal++
    if (d.principalPlaceholder) agg.principalPlaceholder++
    if (d.actorIdMissing) agg.actorIdMissing++
    if (d.actorNameMissing) agg.actorNameMissing++
    if (d.displayNameMissing) agg.displayNameMissing++
    if (d.departmentMissing) agg.departmentMissing++
    if (d.ipMissing) agg.ipMissing++
    if (d.clientMissing) agg.clientMissing++
    if (d.targetMissing) agg.targetMissing++
    if (d.tokenIdMissing) agg.tokenIdMissing++
    if (d.tokenOrAgentWithoutTokenId) agg.tokenOrAgentWithoutTokenId++
    if (d.detailEmpty) agg.detailEmpty++
    if (d.detailNonObject) agg.detailNonObject++
    agg.detailFieldsTotal += d.detailFieldsTotal
    agg.detailFieldsKept += d.detailFieldsKept
    agg.detailFieldsDropped += d.detailFieldsDropped
    agg.detailValuesDropped += d.detailValuesDropped
    if (d.detailRecordsWithDrops) agg.detailRecordsWithDrops++
    if (d.categoryOther) agg.categoryOther++
    if (d.outcomeUnknown) agg.outcomeUnknown++
    if (d.outcomeStatus === 'success') agg.outcomeSuccess++
    if (d.outcomeStatus === 'failure') agg.outcomeFailure++
    if (d.outcomeStatus === 'denied') agg.outcomeDenied++
    if (d.outcomeStatus === 'unavailable') agg.outcomeUnavailable++
    if (d.outcomeStatus === 'cancelled') agg.outcomeCancelled++
    if (d.approvalDecision !== 'not-required') agg.approvalRequired++
    if (d.toolPlaceholder) agg.toolPlaceholder++
    if (d.resourceOmitted) agg.resourceOmitted++
    if (d.authMethodDerived) agg.authMethodDerived++
  }
  return agg
}

// ---------------------------------------------------------------------------
// Control coverage (collector-proposed; analyst must review)
// ---------------------------------------------------------------------------

export function buildControlCoverage(events) {
  const all = events.map((e) => e.eventId)
  const knownCategory = events.filter((e) => e.action.category !== 'other').map((e) => e.eventId)
  const changeOrApproval = events
    .filter((e) => e.approval?.required === true || ['change_control', 'approval'].includes(e.action.category))
    .map((e) => e.eventId)
  const entries = []
  const add = (framework, controlId, eventIds, note) => {
    if (eventIds.length === 0) return
    entries.push({ framework, controlId, eventIds: [...new Set(eventIds)], ...(note ? { note } : {}) })
  }
  add(
    'dengbao',
    '8.1.4.3 a)',
    knownCategory,
    'dsh-ee control-plane audit records mapped to evidence events; events whose action fell back to category "other" are excluded from this row. Reviewer must confirm scope.',
  )
  add('dengbao', '8.1.4.3 b)', all, 'Audit record content (who/when/action/target/result-derived) for every event in this pack.')
  add(
    'dengbao',
    '8.1.7.3 b)',
    changeOrApproval,
    'Approval / change-control records (review.* and request approve/reject actions) present in this export.',
  )
  add('iso27001', 'A.8.15', all, 'All events in this dsh-ee-only export are log/audit records.')
  add('iso27001', 'A.8.32', changeOrApproval, 'Change/approval records present in this export.')
  add('soc2', 'CC7.2', all, 'Collector-proposed monitoring/audit evidence mapping; reviewer must confirm.')
  add('soc2', 'CC8.1', changeOrApproval, 'Change/approval records present in this export.')
  return entries
}
