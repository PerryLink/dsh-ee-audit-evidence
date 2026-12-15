/**
 * Tests for the dsh-ee audit export CLI and strict mapping.
 *
 * All HTTP tests use the local mock server (tools/mock-ee-server.mjs) bound to
 * 127.0.0.1 and the SYNTHETIC fixture (examples/synthetic-audit-records.json).
 * No real dsh-ee instance, real credentials, or customer data is used.
 */

import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  DETAIL_ALLOWLIST,
  MappingError,
  aggregateDiagnostics,
  approvalForAction,
  buildControlCoverage,
  categoryForAction,
  deriveResultStatus,
  filterDetail,
  formatRfc3339,
  loadActionCatalog,
  normalizeAuditRow,
  parseCliTimestamp,
  parseSourceTimestamp,
} from '../lib/ee-audit-map.mjs'
import { chainEvents, generateSigningKeyPair } from '../lib/integrity.mjs'
import { validateSchema } from '../lib/json-schema-lite.mjs'
import { verifyPack } from '../lib/verify-pack-core.mjs'
import { startMockEeServer } from '../tools/mock-ee-server.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'audit-export.mjs')
const VERIFY_CLI = join(ROOT, 'scripts', 'verify-pack.mjs')
const SCHEMA = JSON.parse(readFileSync(join(ROOT, 'schema', 'audit-evidence-pack.schema.json'), 'utf8'))
const CATALOG = loadActionCatalog()
const TMP_DIRS = []

after(() => {
  for (const dir of TMP_DIRS) {
    assert.ok(dir.startsWith(tmpdir()), `refusing to clean non-temp dir: ${dir}`)
    rmSync(dir, { recursive: true, force: true })
  }
})

function makeTmp(prefix = 'dsh-ee-audit-test-') {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  TMP_DIRS.push(dir)
  return dir
}

function cleanEnv(extra = {}) {
  const env = { ...process.env }
  for (const key of Object.keys(env)) {
    if (key.startsWith('DSH_EE_')) delete env[key]
  }
  return { ...env, ...extra }
}

function runNode(script, args, { env, cwd = ROOT, timeoutMs = 20000 } = {}) {
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath, [script, ...args], { cwd, env: env ?? cleanEnv() })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    child.stdout.on('data', (chunk) => (stdout += chunk))
    child.stderr.on('data', (chunk) => (stderr += chunk))
    child.on('close', (code) => {
      clearTimeout(timer)
      resolveRun({ code, stdout, stderr })
    })
  })
}

function runCli(args, opts = {}) {
  return runNode(CLI, args, opts)
}

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

function listFiles(dir) {
  return readdirSync(dir).sort()
}

const BASE_CTX = {
  catalog: CATALOG,
  generatedAt: '2026-12-14T06:10:00Z',
  productVersion: '0.1.0-test',
  retention: { class: 'audit-evidence', retainUntil: '2029-12-14T06:10:00Z', legalHold: false },
}

function mkRow(overrides = {}) {
  return {
    id: 10001,
    actor_id: 1002,
    actor_name: 'alice',
    action: 'auth.login',
    target: 'alice',
    detail: { via: 'oidc', source: 'oidc' },
    ip: '10.0.0.15',
    via: 'web',
    token_id: null,
    client: 'web',
    created_at: '2026-12-14T01:02:11Z',
    actor_display_name: 'Alice Zhang',
    actor_department: 'Platform',
    ...overrides,
  }
}

function normalize(row, ctx = {}) {
  return normalizeAuditRow(row, { ...BASE_CTX, ...ctx })
}

function assertEventSchema(event) {
  const copy = structuredClone(event)
  chainEvents([copy], { chainId: 'test-chain-01' })
  const errors = validateSchema(SCHEMA.$defs.event, copy, { root: SCHEMA })
  assert.deepEqual(errors, [], `event schema errors: ${errors.join('; ')}`)
}

function cliArgs(mock, out, extra = []) {
  return [
    '--base-url',
    mock.baseUrl,
    '--out',
    out,
    '--since',
    '2026-12-14T00:00:00Z',
    '--export-time',
    '2026-12-14T06:10:00Z',
    '--pack-id',
    'ep_20261214_test0001',
    '--run-id',
    'test-run-01',
    '--org-name',
    'Synthetic Test Org (fictional)',
    '--tenant-id',
    'test-tenant',
    '--environment',
    'lab',
    '--host-label',
    'ee-test.internal',
    '--operator',
    'test-operator',
    '--key-id',
    'test-ephemeral-key',
    '--classification',
    'internal',
    ...extra,
  ]
}

// ---------------------------------------------------------------------------
// Mapping unit tests
// ---------------------------------------------------------------------------

test('action categories: overrides, prefixes, connection.tool is configuration, unknown -> other', () => {
  assert.equal(categoryForAction('auth.login', CATALOG), 'authentication')
  assert.equal(categoryForAction('local.call', CATALOG), 'tool_execution')
  assert.equal(categoryForAction('review.approve', CATALOG), 'change_control')
  assert.equal(categoryForAction('review.reject', CATALOG), 'change_control')
  assert.equal(categoryForAction('connection.tool', CATALOG), 'configuration')
  assert.equal(categoryForAction('access.request_approve', CATALOG), 'change_control')
  assert.equal(categoryForAction('connection.request_reject', CATALOG), 'data_access')
  assert.equal(categoryForAction('app_data.export', CATALOG), 'data_export')
  assert.equal(categoryForAction('dsh_release.mirror_failed', CATALOG), 'configuration')
  assert.equal(categoryForAction('user.roles', CATALOG), 'identity_management')
  assert.equal(categoryForAction('something.unmapped', CATALOG), 'other')
})

test('outcome derivation: explicit rules only; unknown is never defaulted to success', () => {
  assert.deepEqual(deriveResultStatus('auth.login', {}), { status: 'success', basis: 'action_name' })
  assert.equal(deriveResultStatus('auth.login_failed', {}).status, 'failure')
  assert.equal(deriveResultStatus('auth.password_change', {}).status, 'success')
  assert.equal(deriveResultStatus('review.approve', {}).status, 'success')
  assert.equal(deriveResultStatus('review.reject', {}).status, 'denied')
  assert.equal(deriveResultStatus('access.request_approve', {}).status, 'success')
  assert.equal(deriveResultStatus('access.request_reject', {}).status, 'denied')
  assert.equal(deriveResultStatus('connection.request_approve', {}).status, 'success')
  assert.equal(deriveResultStatus('connection.request_reject', {}).status, 'denied')
  assert.equal(deriveResultStatus('dsh_release.mirror_failed', {}).status, 'failure')
  assert.equal(deriveResultStatus('embed.deny', {}).status, 'denied')
  assert.equal(deriveResultStatus('job.cancelled', {}).status, 'cancelled')
  assert.equal(deriveResultStatus('thing.unavailable', {}).status, 'unavailable')
  assert.equal(deriveResultStatus('user.roles', {}).status, 'unknown')
  assert.equal(deriveResultStatus('connection.tool', {}).status, 'unknown')
  assert.equal(deriveResultStatus('auth.login', {}).basis, 'action_name')
  assert.deepEqual(deriveResultStatus('local.call', { ok: true }), { status: 'success', basis: 'detail.ok' })
  assert.deepEqual(deriveResultStatus('local.call', { ok: false }), { status: 'failure', basis: 'detail.ok' })
  assert.equal(deriveResultStatus('local.call', {}).status, 'unknown')
  assert.equal(deriveResultStatus('local.call', null).status, 'unknown')
})

test('approval mapping: review and request decisions require approval; others are not-required', () => {
  const a = approvalForAction('review.approve', '10277', 'user:2001', '2026-12-14T02:15:40Z')
  assert.deepEqual(a, {
    required: true,
    approvalId: 'audit:10277',
    policy: 'not-applicable',
    decision: 'approved',
    decidedBy: 'user:2001',
    decidedAt: '2026-12-14T02:15:40Z',
  })
  assert.equal(approvalForAction('review.reject', '10288', 'user:2001', '2026-12-14T02:20:00Z').decision, 'rejected')
  assert.equal(approvalForAction('access.request_reject', '1', 'user:1', '2026-12-14T02:20:00Z').decision, 'rejected')
  assert.equal(approvalForAction('connection.request_approve', '1', 'user:1', '2026-12-14T02:20:00Z').decision, 'approved')
  assert.deepEqual(approvalForAction('user.roles', '1', 'user:1', '2026-12-14T02:20:00Z'), {
    required: false,
    policy: 'not-applicable',
    decision: 'not-required',
  })
})

test('via mapping covers web/user/token/agent/system/cli/client_credentials and placeholders', () => {
  const cases = [
    ['web', 1002, null, true, 'user', 'user:1002', undefined],
    ['web', null, null, true, 'unknown', 'anonymous', undefined],
    ['user', 1002, null, true, 'user', 'user:1002', undefined],
    ['token', 1002, 42, true, 'user', 'user:1002', 'token'],
    ['token', null, 42, true, 'service', 'service:token:42', 'token'],
    ['token', null, null, true, 'service', 'service:anonymous', 'token'],
    ['agent', 1002, 77, true, 'agent', 'user:1002', 'token'],
    ['agent', null, 77, true, 'agent', 'agent:token:77', 'token'],
    ['agent', null, null, true, 'agent', 'agent:anonymous', 'token'],
    ['system', null, null, true, 'system', 'system', undefined],
    ['cli', 9001, null, true, 'service', 'user:9001', 'cli'],
    ['client_credentials', null, 9, true, 'service', 'service:token:9', undefined],
    ['something-new', 1002, null, false, 'user', 'user:1002', undefined],
    ['', null, null, false, 'unknown', 'anonymous', undefined],
  ]
  for (const [via, actorId, tokenId, viaKnown, type, id, authMethod] of cases) {
    const client = actorId === null && tokenId === null && (via === 'token' || via === 'agent') ? '' : 'web'
    const row = mkRow({ action: 'user.roles', via, actor_id: actorId, token_id: tokenId, detail: {}, client })
    const { event, diag } = normalize(row)
    assert.equal(event.principal.type, type, `via=${via} actor=${actorId}`)
    assert.equal(event.principal.id, id, `via=${via} actor=${actorId}`)
    assert.equal(event.principal.authMethod, authMethod, `via=${via} authMethod`)
    assertEventSchema(event)
    assert.equal(diag.viaKnown, viaKnown)
  }
})

test('authMethod derivation is limited to auth.* from detail.source/detail.via', () => {
  assert.equal(normalize(mkRow({ action: 'auth.login', detail: { source: 'local' } })).event.principal.authMethod, 'password')
  assert.equal(normalize(mkRow({ action: 'auth.login', detail: { source: 'ldap' } })).event.principal.authMethod, 'ldap')
  assert.equal(normalize(mkRow({ action: 'auth.login', detail: { via: 'oidc' } })).event.principal.authMethod, 'oidc')
  assert.equal(normalize(mkRow({ action: 'user.roles', detail: { source: 'oidc' } })).event.principal.authMethod, undefined)
  assert.equal(normalize(mkRow({ action: 'auth.login', detail: { source: 'future-sso' } })).event.principal.authMethod, undefined)
})

test('detail allowlist drops sensitive/free-text fields and never echoes dropped names or values', () => {
  const detail = {
    tool: 'invoice.read',
    ok: true,
    duration_ms: 12,
    code: 'timeout',
    version: '1.2.3',
    harness: 'dsh',
    reported: 'local',
    package: '@acme/x',
    role: 'auditor',
    roles: ['auditor', 'viewer'],
    enabled: true,
    status: 'ok',
    via: 'oidc',
    source: 'oidc',
    provider: 'acme',
    mode: 'on',
    op: 'update',
    count: 2,
    size: 3,
    rows: 4,
    note: 'SECRET_NOTE_VALUE',
    reason: 'SECRET_REASON_VALUE',
    args: { secret: 'SECRET_ARGS_VALUE' },
    before: { data: 'SECRET_BEFORE_VALUE' },
    after: { data: 'SECRET_AFTER_VALUE' },
    token: 'SECRET_TOKEN_VALUE',
    password: 'SECRET_PASSWORD_VALUE',
    content: 'SECRET_CONTENT_VALUE',
    oversized: 'x'.repeat(200),
    wrongType: 5,
  }
  const { event, diag } = normalize(mkRow({ action: 'user.roles', detail }))
  const values = event.parameters.values
  for (const key of Object.keys(DETAIL_ALLOWLIST)) {
    assert.ok(key in values, `allowlisted key ${key} should be kept`)
  }
  assert.deepEqual(Object.keys(values).sort(), [...Object.keys(DETAIL_ALLOWLIST)].sort())
  assert.deepEqual(values.roles, ['auditor', 'viewer'])
  assert.equal(values.ok, true)
  assert.equal(values.duration_ms, 12)
  const serialized = JSON.stringify(event)
  for (const secret of [
    'SECRET_NOTE_VALUE',
    'SECRET_REASON_VALUE',
    'SECRET_ARGS_VALUE',
    'SECRET_BEFORE_VALUE',
    'SECRET_AFTER_VALUE',
    'SECRET_TOKEN_VALUE',
    'SECRET_PASSWORD_VALUE',
    'SECRET_CONTENT_VALUE',
  ]) {
    assert.ok(!serialized.includes(secret), `secret leaked: ${secret}`)
  }
  assert.ok(!JSON.stringify(values).includes('note'), 'dropped key name should not appear in values')
  assert.ok(!JSON.stringify(values).includes('reason'), 'dropped key name should not appear in values')
  assert.ok(!JSON.stringify(values).includes('password'), 'dropped key name should not appear in values')
  assert.equal(diag.detailFieldsKept, Object.keys(DETAIL_ALLOWLIST).length)
  assert.equal(diag.detailFieldsDropped, 10)
  assert.ok(event.parameters.summary.includes('dropped') || event.parameters.summary.includes('omitted'))
  assert.equal(event.parameters.redacted, true)
  assert.equal(event.parameters.source, 'platform_record')
  assertEventSchema(event)
})

test('filterDetail rejects oversized/control/wrong/null allowlisted values and counts them', () => {
  const detail = {
    tool: 'x'.repeat(129),
    code: 'bad\ncontrol',
    count: '1',
    size: -1,
    roles: ['ok', 'x'.repeat(65)],
    ok: null,
    version: '1.0.0',
  }
  const f = filterDetail(detail)
  assert.deepEqual(f.values, { version: '1.0.0' })
  assert.equal(f.kept, 1)
  assert.equal(f.dropped, 0)
  assert.equal(f.droppedValues, 6)
  const bad = filterDetail(['SECRET'])
  assert.equal(bad.isObject, false)
  assert.equal(bad.total, 0)
})

test('local.call maps extension/tool/result/parameters and weak-guarantee summary', () => {
  const row = mkRow({
    id: 10312,
    action: 'local.call',
    target: 'local:acme/legacy-oa',
    via: 'token',
    token_id: 42,
    client: 'dsh-local-ext',
    detail: { version: '1.4.0', tool: 'invoice.read', ok: true, duration_ms: 842, reported: 'local', harness: 'dsh' },
  })
  const { event } = normalize(row)
  assert.equal(event.action.category, 'tool_execution')
  assert.equal(event.action.verb, 'local.call')
  assert.equal(event.tool.name, 'local:acme/legacy-oa/invoice.read')
  assert.equal(event.tool.extension, 'acme/legacy-oa')
  assert.equal(event.tool.target, 'invoice.read')
  assert.equal(event.tool.version, '1.4.0')
  assert.equal(event.tool.sandboxMode, 'not-applicable')
  assert.equal(event.tool.approvalPolicy, 'not-applicable')
  assert.deepEqual(event.resource, { type: 'local-extension', id: 'acme/legacy-oa' })
  assert.equal(event.result.status, 'success')
  assert.equal(event.result.durationMs, 842)
  assert.equal(event.source.component, 'api/local')
  assert.equal(event.source.system, 'dsh-ee')
  assert.equal(event.source.recordType, 'audit_log')
  assert.equal(event.principal.tokenId, '42')
  assert.equal(event.principal.authMethod, 'token')
  assert.match(event.parameters.summary, /Local extension self-reported summary/)
  assertEventSchema(event)

  const failed = normalize(mkRow({ id: 10318, action: 'local.call', target: 'local:acme/legacy-oa', via: 'token', token_id: 42, detail: { version: '1.4.0', tool: 'invoice.write', ok: false, duration_ms: 75, reported: 'local', code: 'upstream_error' } }))
  assert.equal(failed.event.result.status, 'failure')
  assert.equal(failed.event.result.errorCode, 'upstream_error')
  assert.equal(failed.event.result.durationMs, 75)

  const missing = normalize(mkRow({ id: 10319, action: 'local.call', target: '', detail: {} }))
  assert.equal(missing.event.tool.name, 'local:unrecorded')
  assert.equal(missing.event.result.status, 'unknown')
  assert.equal(missing.event.resource, undefined)
  assert.equal(missing.diag.toolPlaceholder, true)
  assertEventSchema(missing.event)
})

test('agent tool events, review approval events, and connection.tool mapping', () => {
  const agent = normalize(mkRow({ id: 10342, action: 'user.roles', target: 'dave', via: 'agent', token_id: 77, client: 'dsh-agent', detail: { tool: 'ee_users', roles: ['auditor'], id: 1004 } }))
  assert.equal(agent.event.principal.type, 'agent')
  assert.equal(agent.event.principal.id, 'user:1002')
  assert.equal(agent.event.tool.name, 'ee_users')
  assert.equal(agent.event.action.category, 'identity_management')
  assert.equal(agent.event.result.status, 'unknown')
  assert.deepEqual(agent.event.parameters.values, { tool: 'ee_users', roles: ['auditor'] })
  assert.equal(agent.event.source.component, 'api/admin')
  assertEventSchema(agent.event)

  const review = normalize(mkRow({ id: 10277, action: 'review.approve', target: '@acme/legacy-oa@1.2.3', detail: { count: 1, note: 'SECRET_NOTE' } }))
  assert.equal(review.event.action.category, 'change_control')
  assert.equal(review.event.approval.required, true)
  assert.equal(review.event.approval.approvalId, 'audit:10277')
  assert.equal(review.event.approval.decision, 'approved')
  assert.equal(review.event.approval.decidedBy, 'user:1002')
  assert.equal(review.event.result.status, 'success')
  assert.equal(review.event.tool, null)
  assert.ok(!JSON.stringify(review.event).includes('SECRET_NOTE'))
  assertEventSchema(review.event)

  const conn = normalize(mkRow({ id: 10355, action: 'connection.tool', target: 'crm__search', detail: { enabled: true, roles: ['sales'] } }))
  assert.equal(conn.event.action.category, 'configuration')
  assert.equal(conn.event.tool, null)
  assert.deepEqual(conn.event.resource, { type: 'connection-tool', id: 'crm__search' })
  assert.deepEqual(conn.event.parameters.values, { enabled: true, roles: ['sales'] })
  assert.equal(conn.event.result.status, 'unknown')
  assertEventSchema(conn.event)
})

test('missing optional source fields are omitted without fabrication and counted in diagnostics', () => {
  const row = mkRow({ id: 10360, action: 'dsh_release.mirror_failed', actor_id: null, actor_name: '', actor_display_name: '', actor_department: '', target: '', detail: null, ip: '', client: '', via: 'system', token_id: null })
  const { event, diag } = normalize(row)
  assert.equal(event.principal.type, 'system')
  assert.equal(event.principal.id, 'system')
  assert.equal(event.principal.username, undefined)
  assert.equal(event.principal.displayName, undefined)
  assert.equal(event.principal.department, undefined)
  assert.equal(event.principal.sourceIp, undefined)
  assert.equal(event.principal.client, undefined)
  assert.equal(event.resource, undefined)
  assert.equal(event.tool, null)
  assert.equal(event.parameters.values, undefined)
  assert.equal(event.result.status, 'failure')
  assert.equal(event.source.component, 'api/admin')
  assert.equal(diag.actorIdMissing, true)
  assert.equal(diag.actorNameMissing, true)
  assert.equal(diag.targetMissing, true)
  assert.equal(diag.detailEmpty, true)
  assert.equal(diag.resourceOmitted, true)
  assertEventSchema(event)
})

test('detail non-object is omitted and not copied', () => {
  const { event, diag } = normalize(mkRow({ id: 10361, detail: ['SECRET_ARRAY', { secret: 'SECRET_OBJ' }] }))
  assert.equal(diag.detailNonObject, true)
  assert.equal(event.parameters.values, undefined)
  assert.ok(!JSON.stringify(event).includes('SECRET_'))
  assert.match(event.parameters.summary, /not a JSON object/)
  assertEventSchema(event)
})

test('timestamps: timezone normalization, sub-ms truncation, invalid values fail strictly', () => {
  const row = mkRow({ id: 10500, created_at: '2026-12-14T09:02:11.123456789+08:00' })
  const { event } = normalize(row)
  assert.equal(event.occurredAt, '2026-12-14T01:02:11.123Z')
  assert.equal(parseSourceTimestamp('2026-12-14T01:02:11Z').iso, '2026-12-14T01:02:11Z')
  assert.equal(parseSourceTimestamp('2026-02-30T01:02:11Z'), null)
  assert.equal(parseSourceTimestamp('2026-12-14 01:02:11'), null)
  assert.equal(parseSourceTimestamp(null), null)
  assert.equal(parseCliTimestamp('2026-12-14'), Date.parse('2026-12-14T00:00:00Z'))
  assert.equal(parseCliTimestamp('not-a-time'), null)
  assert.throws(() => normalize(mkRow({ created_at: 'not-a-date' })), MappingError)
  assert.throws(() => normalize(mkRow({ id: 'abc' })), MappingError)
  assert.throws(() => normalize(mkRow({ action: 'Bad Action' })), MappingError)
  assert.throws(() => normalize(mkRow({ action: '' })), MappingError)
  assert.equal(formatRfc3339(Date.parse('2026-12-14T01:02:11.000Z')), '2026-12-14T01:02:11Z')
})

test('numeric string ids normalize consistently and eventId stays stable', () => {
  const { event } = normalize(mkRow({ id: '0010231' }))
  assert.equal(event.eventId, 'ev_ee_audit_10231')
  assert.equal(event.source.recordId, '10231')
})

test('controlCoverage references mapped controls and change/approval subsets', () => {
  const events = [
    normalize(mkRow({ id: 1, action: 'auth.login' })).event,
    normalize(mkRow({ id: 2, action: 'review.approve', target: '@acme/x@1.0.0' })).event,
    normalize(mkRow({ id: 3, action: 'custom.unknown', target: 'thing', detail: {} })).event,
  ]
  const coverage = buildControlCoverage(events)
  const idsFor = (fw, cid) => coverage.find((c) => c.framework === fw && c.controlId === cid)?.eventIds ?? []
  assert.deepEqual(idsFor('iso27001', 'A.8.15'), ['ev_ee_audit_1', 'ev_ee_audit_2', 'ev_ee_audit_3'])
  assert.deepEqual(idsFor('dengbao', '8.1.7.3 b)'), ['ev_ee_audit_2'])
  assert.deepEqual(idsFor('soc2', 'CC8.1'), ['ev_ee_audit_2'])
  assert.ok(!idsFor('dengbao', '8.1.4.3 a)').includes('ev_ee_audit_3'), 'other-category event excluded from AUD-01 row')
})

test('aggregateDiagnostics summarizes outcomes, redaction, and missing fields', () => {
  const diags = [
    normalize(mkRow({ id: 1, action: 'auth.login', detail: { via: 'oidc', note: 'drop' } })).diag,
    normalize(mkRow({ id: 2, action: 'user.roles', detail: {} })).diag,
    normalize(mkRow({ id: 3, action: 'local.call', target: 'local:a/b', detail: { tool: 't', ok: false } })).diag,
  ]
  const agg = aggregateDiagnostics(diags)
  assert.equal(agg.total, 3)
  assert.equal(agg.outcomeSuccess, 1)
  assert.equal(agg.outcomeFailure, 1)
  assert.equal(agg.outcomeUnknown, 1)
  assert.equal(agg.detailFieldsDropped, 1)
  assert.equal(agg.detailRecordsWithDrops, 1)
})

// ---------------------------------------------------------------------------
// CLI integration tests
// ---------------------------------------------------------------------------

test('CLI: cookie-auth paginated export, mapping, redaction, and verify-pack', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out, ['--page-size', '3', '--limitation', 'SYNTHETIC TEST DATA ONLY: no real principals or events.']), {
      env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }),
    })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    assert.match(res.stdout, /RESULT: PASS/)
    assert.match(res.stdout, /pages: 5/)
    assert.match(res.stdout, /exported: 12/)
    assert.deepEqual(listFiles(out), ['README.txt', 'SHA256SUMS', 'events.jsonl', 'manifest.json'])

    // Requests: 5 audit pages (3+3+3+3+empty) with before cursor; then healthz.
    const auditRequests = mock.requests.filter((r) => r.path === '/api/admin/audit')
    assert.equal(auditRequests.length, 5)
    assert.equal(auditRequests[0].query.since, '2026-12-14T00:00:00Z')
    assert.equal(auditRequests[0].query.limit, '3')
    assert.equal(auditRequests[0].query.before, undefined)
    assert.equal(auditRequests[1].query.before, '10360')
    assert.equal(auditRequests[2].query.before, '10318')
    assert.equal(auditRequests[3].query.before, '10277')
    assert.equal(auditRequests[4].query.before, '10231')
    for (const r of auditRequests) {
      assert.equal(r.cookie, `dsh_ee_session=${mock.expectedCookie}`)
      assert.equal(r.authorization, null, 'cookie-auth run must not send Authorization')
    }
    const healthzReq = mock.requests.find((r) => r.path === '/healthz')
    assert.ok(healthzReq, 'healthz probe should run when product version is not supplied')
    assert.equal(healthzReq.authorization, null)
    assert.equal(healthzReq.cookie, null)

    const manifest = readJson(join(out, 'manifest.json'))
    assert.equal(manifest.packId, 'ep_20261214_test0001')
    assert.equal(manifest.generatedAt, '2026-12-14T06:10:00Z')
    assert.equal(manifest.events.length, 12)
    assert.equal(manifest.integrity.chain.eventCount, 12)
    assert.equal(manifest.integrity.signature.keyId, 'test-ephemeral-key')
    assert.equal(manifest.scope.period.from, '2026-12-14T00:00:00Z')
    assert.equal(manifest.scope.period.to, '2026-12-14T06:10:00Z')
    assert.deepEqual(manifest.scope.systems, ['dsh-ee'])
    assert.deepEqual(manifest.scope.hosts, ['ee-test.internal'])
    assert.equal(manifest.organization.environment, 'lab')
    assert.equal(manifest.classification, 'internal')
    assert.equal(manifest.export.packageFormat, 'directory')
    assert.equal(manifest.export.compression, 'none')
    assert.ok(manifest.events.some((e) => e.parameters.summary.includes('allowlist')))
    assert.ok(manifest.limitations.some((l) => l.includes('SYNTHETIC TEST DATA ONLY')))
    assert.ok(manifest.limitations.some((l) => l.includes('web session cookie')))
    assert.ok(manifest.limitations.some((l) => l.includes('unknown')))
    assert.ok(manifest.limitations.some((l) => l.includes('ephemeral')))
    assert.ok(manifest.limitations.some((l) => l.includes('DETAIL REDACTION')))

    // Chronological order, stable ids, mapped fields.
    const ids = manifest.events.map((e) => e.source.recordId)
    assert.deepEqual(ids, ['10231', '10236', '10254', '10277', '10288', '10312', '10318', '10342', '10355', '10360', '10365', '10370'])
    for (let i = 1; i < manifest.events.length; i++) {
      assert.ok(Date.parse(manifest.events[i - 1].occurredAt) <= Date.parse(manifest.events[i].occurredAt))
      assert.equal(manifest.events[i].integrity.seq, i)
    }
    const byId = Object.fromEntries(manifest.events.map((e) => [e.source.recordId, e]))
    assert.equal(byId['10231'].action.category, 'authentication')
    assert.equal(byId['10231'].principal.authMethod, 'oidc')
    assert.equal(byId['10236'].principal.type, 'unknown')
    assert.equal(byId['10236'].principal.id, 'anonymous')
    assert.equal(byId['10236'].result.status, 'failure')
    assert.equal(byId['10254'].result.status, 'unknown')
    assert.deepEqual(byId['10254'].parameters.values, { roles: ['auditor'] })
    assert.equal(byId['10277'].approval.decision, 'approved')
    assert.equal(byId['10277'].approval.approvalId, 'audit:10277')
    assert.equal(byId['10288'].result.status, 'denied')
    assert.equal(byId['10288'].approval.decision, 'rejected')
    assert.equal(byId['10312'].tool.name, 'local:acme/legacy-oa/invoice.read')
    assert.equal(byId['10312'].result.durationMs, 842)
    assert.equal(byId['10318'].result.status, 'failure')
    assert.equal(byId['10318'].result.errorCode, 'upstream_error')
    assert.equal(byId['10342'].principal.type, 'agent')
    assert.equal(byId['10342'].tool.name, 'ee_users')
    assert.equal(byId['10355'].action.category, 'configuration')
    assert.equal(byId['10355'].tool, null)
    assert.equal(byId['10360'].principal.type, 'system')
    assert.equal(byId['10360'].result.status, 'failure')
    assert.equal(byId['10365'].principal.type, 'service')
    assert.equal(byId['10365'].principal.authMethod, 'cli')
    assert.equal(byId['10370'].resource, undefined)

    // events.jsonl equals manifest.events (JSONL ordering) and contains no secrets/notes.
    const jsonl = readFileSync(join(out, 'events.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
    assert.equal(jsonl.length, 12)
    assert.deepEqual(jsonl.map((e) => e.eventId), manifest.events.map((e) => e.eventId))
    const allOutput = ['manifest.json', 'events.jsonl', 'README.txt', 'SHA256SUMS']
      .map((f) => readFileSync(join(out, f), 'utf8'))
      .join('\n')
    for (const forbidden of [
      mock.expectedCookie,
      mock.expectedToken,
      'Synthetic approval note',
      'Synthetic rejection note',
      'synthetic failed-login reason',
      'must be omitted',
    ]) {
      assert.ok(!allOutput.includes(forbidden), `forbidden value leaked: ${forbidden}`)
      assert.ok(!res.stdout.includes(forbidden) && !res.stderr.includes(forbidden), `leaked to console: ${forbidden}`)
    }
    assert.ok(!allOutput.includes('PRIVATE KEY'), 'private key must never be written')
    assert.ok(!allOutput.includes('dsh_ee_session='), 'cookie header must not be written')

    // Existing offline verifier passes on the generated export.
    const verify = await runNode(VERIFY_CLI, [join(out, 'manifest.json')])
    assert.equal(verify.code, 0, `verify-pack failed:\n${verify.stdout}\n${verify.stderr}`)
    assert.match(verify.stdout, /RESULT: VALID/)
    const verifyDirect = verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out })
    assert.equal(verifyDirect.ok, true, verifyDirect.errors.join('; '))

    // SHA256SUMS covers all three files and matches.
    const sums = readFileSync(join(out, 'SHA256SUMS'), 'utf8').trim().split('\n')
    assert.equal(sums.length, 3)
    assert.deepEqual(sums.map((l) => l.split(/\s+/)[1]).sort(), ['README.txt', 'events.jsonl', 'manifest.json'])
  } finally {
    await mock.close()
  }
})

test('CLI: Bearer token mode works for gateways and never prints the token', { timeout: 30000 }, async () => {
  const token = 'test-bearer-SENTINEL-7c1d'
  const mock = await startMockEeServer({ authMode: 'bearer', expectedToken: token })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out, ['--page-size', '50']), { env: cleanEnv({ DSH_EE_TOKEN: token }) })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    const auditRequests = mock.requests.filter((r) => r.path === '/api/admin/audit')
    assert.ok(auditRequests.length >= 1)
    for (const r of auditRequests) {
      assert.equal(r.authorization, `Bearer ${token}`)
      assert.equal(r.cookie, null)
    }
    const allOutput = ['manifest.json', 'events.jsonl', 'README.txt', 'SHA256SUMS']
      .map((f) => readFileSync(join(out, f), 'utf8'))
      .join('\n')
    assert.ok(!allOutput.includes(token))
    assert.ok(!res.stdout.includes(token) && !res.stderr.includes(token))
    const manifest = readJson(join(out, 'manifest.json'))
    assert.ok(manifest.limitations.some((l) => l.includes('Authorization: Bearer token')))
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)

    // --token flag works too and is not echoed.
    const out2 = makeTmp()
    const res2 = await runCli(cliArgs(mock, out2, ['--token', token, '--page-size', '50']), { env: cleanEnv() })
    assert.equal(res2.code, 0, `stdout:\n${res2.stdout}\nstderr:\n${res2.stderr}`)
    assert.ok(!res2.stdout.includes(token) && !res2.stderr.includes(token))
    assert.equal(verifyPack({ packPath: join(out2, 'manifest.json'), exportDir: out2 }).ok, true)
  } finally {
    await mock.close()
  }
})

test('CLI: stock-main simulation rejects Bearer-only with exit 3, cookie succeeds; token is not printed', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = join(makeTmp(), 'export')
  const token = 'test-stock-main-SENTINEL-2b8e'
  try {
    const denied = await runCli(cliArgs(mock, out), { env: cleanEnv({ DSH_EE_TOKEN: token }) })
    assert.equal(denied.code, 3, `stdout:\n${denied.stdout}\nstderr:\n${denied.stderr}`)
    assert.match(denied.stderr, /authentication failed \(HTTP 401/)
    assert.match(denied.stderr, /dsh_ee_session/)
    assert.ok(!denied.stderr.includes(token) && !denied.stdout.includes(token))
    assert.ok(!existsSync(out), 'no output should be written on auth failure')
    assert.ok(mock.requests.some((r) => r.authorization === `Bearer ${token}` && r.cookie === null))

    const allowed = await runCli(cliArgs(mock, out), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(allowed.code, 0, `stdout:\n${allowed.stdout}\nstderr:\n${allowed.stderr}`)
    assert.ok(existsSync(join(out, 'manifest.json')))
  } finally {
    await mock.close()
  }
})

test('CLI: 403 forbidden exits 3', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'forbid' })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(res.code, 3)
    assert.match(res.stderr, /authorization failed \(HTTP 403/)
    assert.match(res.stderr, /audit\.view/)
    assert.ok(!existsSync(join(out, 'manifest.json')))
  } finally {
    await mock.close()
  }
})

test('CLI: timeout exits 5', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie', delayMs: 500 })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out, ['--timeout-ms', '100']), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(res.code, 5, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    assert.match(res.stderr, /timed out after 100 ms/)
    assert.ok(!existsSync(join(out, 'manifest.json')))
  } finally {
    await mock.close()
  }
})

test('CLI: empty result exits 4 and writes no pack', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie', empty: true })
  const future = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  const out2 = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(res.code, 4)
    assert.match(res.stderr, /no audit records to export/)
    assert.ok(!existsSync(join(out, 'manifest.json')))
    // Empty due to time window: no matching rows also exits 4.
    const res2 = await runCli(
      ['--base-url', future.baseUrl, '--out', out2, '--since', '2030-01-01T00:00:00Z', '--export-time', '2030-01-02T00:00:00Z'],
      { env: cleanEnv({ DSH_EE_COOKIE: future.expectedCookie }) },
    )
    assert.equal(res2.code, 4, `stdout:\n${res2.stdout}\nstderr:\n${res2.stderr}`)
    assert.match(res2.stderr, /zero rows/)
  } finally {
    await mock.close()
    await future.close()
  }
})

test('CLI: --limit caps newest matching records, --page-size paginates, limitation discloses cap', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out, ['--page-size', '2', '--limit', '5']), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    const auditRequests = mock.requests.filter((r) => r.path === '/api/admin/audit')
    assert.equal(auditRequests.length, 3, 'should stop as soon as limit is reached')
    assert.deepEqual(auditRequests.map((r) => r.query.before ?? null), [null, '10365', '10355'])
    const manifest = readJson(join(out, 'manifest.json'))
    assert.equal(manifest.events.length, 5)
    assert.deepEqual(manifest.events.map((e) => e.source.recordId), ['10342', '10355', '10360', '10365', '10370'])
    assert.ok(manifest.limitations.some((l) => l.includes('LIMIT: export was capped at --limit 5')))
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)
  } finally {
    await mock.close()
  }
})

test('CLI: --until, --action, --actor, --via and --q are passed through and reflected in scope', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  try {
    const res = await runCli(
      cliArgs(mock, out, ['--until', '2026-12-14T04:00:00Z', '--action', 'local.call', '--actor', '1002', '--via', 'token', '--q', 'legacy']),
      { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) },
    )
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    const req = mock.requests.find((r) => r.path === '/api/admin/audit')
    assert.equal(req.query.until, '2026-12-14T04:00:00Z')
    assert.equal(req.query.action, 'local.call')
    assert.equal(req.query.actor, '1002')
    assert.equal(req.query.via, 'token')
    assert.equal(req.query.q, 'legacy')
    assert.equal(req.query.since, '2026-12-14T00:00:00Z')
    const manifest = readJson(join(out, 'manifest.json'))
    assert.deepEqual(manifest.events.map((e) => e.source.recordId), ['10312', '10318'])
    assert.equal(manifest.scope.period.to, '2026-12-14T04:00:00Z')
    assert.ok(manifest.scope.description.includes('action=local.call'))
    assert.ok(manifest.limitations.some((l) => l.includes('FILTERS:')))
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)
  } finally {
    await mock.close()
  }
})

test('CLI: persistent signing key, keyId, no private key leak, tamper detection', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  const keyDir = makeTmp('dsh-ee-audit-key-')
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair()
  const keyPath = join(keyDir, 'synthetic-test-key.pem')
  writeFileSync(keyPath, privateKeyPem, { mode: 0o600 })
  try {
    const res = await runCli(cliArgs(mock, out, ['--signing-key', keyPath, '--key-id', 'test-persistent-key-01', '--page-size', '50']), {
      env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }),
    })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    const manifest = readJson(join(out, 'manifest.json'))
    assert.equal(manifest.integrity.signature.keyId, 'test-persistent-key-01')
    assert.equal(manifest.integrity.signature.publicKeyPem, publicKeyPem)
    assert.ok(manifest.limitations.some((l) => l.includes('persistent key')))
    assert.ok(!manifest.limitations.some((l) => l.startsWith('SIGNING KEY: an ephemeral')))
    for (const f of listFiles(out)) {
      const text = readFileSync(join(out, f), 'utf8')
      assert.ok(!text.includes('PRIVATE KEY'), `${f} must not contain the private key`)
      assert.ok(!text.includes(privateKeyPem.split('\n')[1]), `${f} must not contain key material`)
    }
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)

    // Tamper test: copy, alter one event parameter, verification must fail.
    const tampered = makeTmp('dsh-ee-audit-tamper-')
    cpSync(out, tampered, { recursive: true })
    const eventsPath = join(tampered, 'events.jsonl')
    const lines = readFileSync(eventsPath, 'utf8').trim().split('\n')
    const first = JSON.parse(lines[0])
    first.parameters.summary = 'tampered summary'
    lines[0] = JSON.stringify(first)
    writeFileSync(eventsPath, lines.join('\n') + '\n')
    const verifyTampered = await runNode(VERIFY_CLI, [join(tampered, 'manifest.json')])
    assert.equal(verifyTampered.code, 1)
    assert.match(verifyTampered.stdout, /RESULT: INVALID|FAIL/)
  } finally {
    await mock.close()
  }
})

test('CLI: --no-healthz falls back to unknown product version with disclosure', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie', healthz: false })
  const out = makeTmp()
  try {
    const res = await runCli(cliArgs(mock, out, ['--no-healthz', '--page-size', '50']), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    assert.ok(!mock.requests.some((r) => r.path === '/healthz'))
    const manifest = readJson(join(out, 'manifest.json'))
    assert.equal(manifest.events[0].source.productVersion, 'unknown')
    assert.ok(manifest.limitations.some((l) => l.includes('PRODUCT VERSION UNKNOWN')))
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)
  } finally {
    await mock.close()
  }
})

test('CLI: env fallbacks (base URL, cookie, signing key, org metadata, retention, product version, legal hold)', { timeout: 30000 }, async () => {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  const keyDir = makeTmp('dsh-ee-audit-envkey-')
  const { privateKeyPem } = generateSigningKeyPair()
  const keyPath = join(keyDir, 'env-key.pem')
  writeFileSync(keyPath, privateKeyPem, { mode: 0o600 })
  try {
    const res = await runCli(['--out', out, '--export-time', '2026-12-14T06:10:00Z', '--pack-id', 'ep_20261214_env00001', '--run-id', 'env-run-01', '--page-size', '50', '--legal-hold'], {
      env: cleanEnv({
        DSH_EE_BASE_URL: mock.baseUrl,
        DSH_EE_COOKIE: mock.expectedCookie,
        DSH_EE_AUDIT_SIGNING_KEY: keyPath,
        DSH_EE_AUDIT_KEY_ID: 'env-key-01',
        DSH_EE_ORG_NAME: 'Env Org (fictional)',
        DSH_EE_TENANT_ID: 'env-tenant',
        DSH_EE_ENVIRONMENT: 'staging',
        DSH_EE_HOST_LABEL: 'env-host.internal',
        DSH_EE_PRODUCT_VERSION: '9.9.9-test',
        DSH_EE_AUDIT_OPERATOR: 'env-operator',
        DSH_EE_RETENTION_DAYS: '180',
        DSH_EE_TIMEOUT_MS: '5000',
      }),
    })
    assert.equal(res.code, 0, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    const manifest = readJson(join(out, 'manifest.json'))
    assert.equal(manifest.integrity.signature.keyId, 'env-key-01')
    assert.equal(manifest.organization.name, 'Env Org (fictional)')
    assert.equal(manifest.organization.tenantId, 'env-tenant')
    assert.equal(manifest.organization.environment, 'staging')
    assert.equal(manifest.scope.hosts[0], 'env-host.internal')
    assert.equal(manifest.generator.operator, 'env-operator')
    assert.equal(manifest.retention.retentionDays, 180)
    assert.equal(manifest.retention.legalHold, true)
    assert.equal(manifest.events[0].source.productVersion, '9.9.9-test')
    assert.equal(manifest.events[0].retention.legalHold, true)
    assert.ok(manifest.limitations.some((l) => l.includes('persistent key')))
    assert.ok(!mock.requests.some((r) => r.path === '/healthz'), 'explicit product version should skip /healthz')
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)
  } finally {
    await mock.close()
  }
})

test('CLI: malformed JSON, redirect refusal, stalled pagination and bad records exit 6', { timeout: 60000 }, async () => {
  // malformed JSON
  const malformed = await startMockEeServer({ authMode: 'none', malformed: true })
  try {
    const out = makeTmp()
    const res = await runCli(['--base-url', malformed.baseUrl, '--out', out, '--export-time', '2026-12-14T06:10:00Z'], { env: cleanEnv() })
    assert.equal(res.code, 6, `stderr:\n${res.stderr}`)
    assert.match(res.stderr, /non-JSON/)
  } finally {
    await malformed.close()
  }

  // redirect must not be followed
  const redirect = await startMockEeServer({ authMode: 'none', forceStatus: 302, forceLocation: 'https://example.invalid/elsewhere' })
  try {
    const out = makeTmp()
    const res = await runCli(['--base-url', redirect.baseUrl, '--out', out, '--export-time', '2026-12-14T06:10:00Z'], { env: cleanEnv() })
    assert.equal(res.code, 6, `stderr:\n${res.stderr}`)
    assert.match(res.stderr, /redirect/i)
    assert.equal(redirect.requests.filter((r) => r.path === '/api/admin/audit').length, 1, 'redirect must not be followed')
  } finally {
    await redirect.close()
  }

  // stalled pagination (before ignored) -> duplicate ids
  const stalled = await startMockEeServer({ authMode: 'cookie', ignoreBefore: true })
  try {
    const out = makeTmp()
    const res = await runCli(cliArgs(stalled, out, ['--page-size', '3']), { env: cleanEnv({ DSH_EE_COOKIE: stalled.expectedCookie }) })
    assert.equal(res.code, 6, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`)
    assert.match(res.stderr, /duplicate audit id|pagination did not advance/)
  } finally {
    await stalled.close()
  }

  // invalid source action (strict mapping)
  const badRecords = [{ id: 1, actor_id: 1, actor_name: 'a', action: 'Bad Action', target: 'x', detail: {}, ip: '1.1.1.1', via: 'web', token_id: null, client: 'web', created_at: '2026-12-14T01:00:00Z', actor_display_name: '', actor_department: '' }]
  const bad = await startMockEeServer({ authMode: 'cookie', records: badRecords })
  try {
    const out = makeTmp()
    const res = await runCli(cliArgs(bad, out), { env: cleanEnv({ DSH_EE_COOKIE: bad.expectedCookie }) })
    assert.equal(res.code, 6, `stderr:\n${res.stderr}`)
    assert.match(res.stderr, /could not be mapped/)
  } finally {
    await bad.close()
  }
})

test('CLI: usage errors exit 2; no credentials echoed; --force overwrites known files only', { timeout: 30000 }, async () => {
  // missing required args
  assert.equal((await runCli(['--help'])).code, 0)
  assert.equal((await runCli(['--version'])).code, 0)
  const noOut = await runCli(['--base-url', 'https://example.invalid'])
  assert.equal(noOut.code, 2)
  assert.match(noOut.stderr, /--out is required/)
  const badSince = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--since', 'yesterday'])
  assert.equal(badSince.code, 2)
  const badPage = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--page-size', '201'])
  assert.equal(badPage.code, 2)
  const badLimit = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--limit', '0'])
  assert.equal(badLimit.code, 2)
  const badPack = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--pack-id', 'nope'])
  assert.equal(badPack.code, 2)
  const badUrl = await runCli(['--base-url', 'http://user:secretpass@127.0.0.1:1', '--out', makeTmp()])
  assert.equal(badUrl.code, 2)
  assert.ok(!badUrl.stderr.includes('secretpass'), 'embedded URL credentials must not be echoed')
  const unknown = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--bogus', 'secret-value'])
  assert.equal(unknown.code, 2)
  assert.ok(!unknown.stderr.includes('secret-value'), 'unknown option value must not be echoed')
  const badKey = await runCli(['--base-url', 'https://example.invalid', '--out', makeTmp(), '--signing-key', join(makeTmp(), 'missing.pem')])
  assert.equal(badKey.code, 2)

  // non-empty output dir refuses without --force, then succeeds with --force and preserves foreign files
  const mock = await startMockEeServer({ authMode: 'cookie' })
  const out = makeTmp()
  writeFileSync(join(out, 'keep-me.txt'), 'keep\n')
  try {
    const refused = await runCli(cliArgs(mock, out, ['--page-size', '50']), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(refused.code, 2)
    assert.match(refused.stderr, /not empty/)
    assert.ok(!existsSync(join(out, 'manifest.json')))
    const forced = await runCli(cliArgs(mock, out, ['--page-size', '50', '--force']), { env: cleanEnv({ DSH_EE_COOKIE: mock.expectedCookie }) })
    assert.equal(forced.code, 0, `stdout:\n${forced.stdout}\nstderr:\n${forced.stderr}`)
    assert.ok(existsSync(join(out, 'manifest.json')))
    assert.equal(readFileSync(join(out, 'keep-me.txt'), 'utf8'), 'keep\n')
    assert.equal(verifyPack({ packPath: join(out, 'manifest.json'), exportDir: out }).ok, true)
  } finally {
    await mock.close()
  }
})

test('committed examples/synthetic-audit-export is verifiable and contains no fixture secrets/notes', async () => {
  const exportDir = join(ROOT, 'examples', 'synthetic-audit-export')
  const manifestPath = join(exportDir, 'manifest.json')
  assert.ok(existsSync(manifestPath), 'examples/synthetic-audit-export/manifest.json missing')
  const result = verifyPack({ packPath: manifestPath, exportDir })
  assert.equal(result.ok, true, result.errors.join('; '))
  const manifest = readJson(manifestPath)
  assert.equal(manifest.packId, 'ep_20261214_audit001')
  assert.equal(manifest.events.length, 12)
  assert.ok(manifest.limitations.some((l) => l.includes('SYNTHETIC LAB DATA ONLY')))
  const fixture = readJson(join(ROOT, 'examples', 'synthetic-audit-records.json'))
  const all = ['manifest.json', 'events.jsonl', 'README.txt', 'SHA256SUMS'].map((f) => readFileSync(join(exportDir, f), 'utf8')).join('\n')
  for (const forbidden of [
    fixture.auth.syntheticCookie,
    fixture.auth.syntheticToken,
    'Synthetic approval note',
    'Synthetic rejection note',
    'synthetic failed-login reason',
    'must be omitted',
  ]) {
    assert.ok(!all.includes(forbidden), `committed example leaked: ${forbidden}`)
  }
  const verify = await runNode(VERIFY_CLI, [manifestPath])
  assert.equal(verify.code, 0, verify.stdout + verify.stderr)
  assert.match(verify.stdout, /RESULT: VALID/)
})
