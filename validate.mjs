#!/usr/bin/env node
/**
 * Validator for the DSH / dsh-ee enterprise audit-evidence MVP.
 *
 * Checks:
 *   1. mapping/control-mapping.yaml structure, required fields, control-ID syntax, source refs
 *   2. mapping/control-mapping.csv matches YAML (header, rows, cells)
 *   3. audit evidence pack schema hygiene + positive sample + negative fixtures
 *   4. synthetic pack: schema, hash chain, Ed25519 signature, export files, SHA256SUMS,
 *      events.jsonl/manifest consistency, retention/time bounds, control coverage
 *   4b. CLI-generated synthetic audit export (examples/synthetic-audit-export): verify-pack,
 *      no synthetic credential/free-text leaks, dsh-ee-only scope and auth disclosure
 *   5. schema/source-field-mapping.yaml coverage of dsh-ee audit_logs & DSH approval fields
 *   6. lts/lts-checklist.yaml structure, refs, phases; LTS-POLICY.md ↔ checklist ID consistency
 *   7. Markdown relative links exist; URL syntax (https) in YAML/JSON/MD
 *   8. README required sections
 *   8b. package.json scripts/bin for the executable audit export and tests
 *   9. Optional --online: HTTP reachability of source URLs (bot-protected pages warned)
 *
 * Usage: node validate.mjs [--online] [--json]
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseYamlFile } from './lib/mini-yaml.mjs'
import { parseCsv } from './lib/csv.mjs'
import { checkSchemaHygiene, validateSchema } from './lib/json-schema-lite.mjs'
import { canonicalJson } from './lib/integrity.mjs'
import { verifyPack } from './lib/verify-pack-core.mjs'
import { HEADERS as MAPPING_HEADERS, buildCsv, mappingRows } from './tools/build-mapping.mjs'

const ROOT = dirname(fileURLToPath(import.meta.url))
const ONLINE = process.argv.includes('--online')
const JSON_OUT = process.argv.includes('--json')

const errors = []
const warnings = []
const sections = []
let current = null

function section(name, fn) {
  current = { name, ok: true, details: [] }
  sections.push(current)
  try {
    fn()
  } catch (err) {
    fail(`unexpected error: ${err.message}`)
    if (err.stack) current.details.push(err.stack.split('\n').slice(0, 3).join(' | '))
  }
  if (current.details.some((d) => d.startsWith('ERROR'))) current.ok = false
}
function ok(msg) {
  current.details.push(`OK ${msg}`)
}
function fail(msg) {
  current.ok = false
  current.details.push(`ERROR ${msg}`)
  errors.push(`[${current.name}] ${msg}`)
}
function warn(msg) {
  current.details.push(`WARN ${msg}`)
  warnings.push(`[${current.name}] ${msg}`)
}
function need(cond, msg) {
  if (!cond) fail(msg)
  return Boolean(cond)
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0
}

const stats = {}

// ---------------------------------------------------------------------------
// 1. Control mapping YAML
// ---------------------------------------------------------------------------
let mappingDoc = null
section('control-mapping.yaml', () => {
  const p = join(ROOT, 'mapping', 'control-mapping.yaml')
  if (!need(existsSync(p), 'mapping/control-mapping.yaml missing')) return
  mappingDoc = parseYamlFile(readFileSync(p, 'utf8'), 'control-mapping.yaml')
  need(mappingDoc.schemaVersion === '0.1.0', 'schemaVersion must be "0.1.0"')
  const meta = mappingDoc.meta
  if (!need(meta && typeof meta === 'object', 'meta missing')) return
  for (const k of ['title', 'version', 'updated', 'status', 'disclaimer', 'boundary', 'scope', 'method', 'statusLegend', 'frameworks', 'sources']) {
    need(meta[k] !== undefined && meta[k] !== null, `meta.${k} missing`)
  }
  need(/^template-not-certification$/.test(meta.status ?? ''), 'meta.status should be "template-not-certification"')
  need(/不构成认证结论/.test(meta.disclaimer ?? ''), 'meta.disclaimer must state it is not a certification conclusion')
  need(/不采集客户数据/.test(meta.boundary ?? '') || /合成数据/.test(meta.boundary ?? ''), 'meta.boundary must state no customer data / synthetic data')
  need(Array.isArray(meta.frameworks) && meta.frameworks.length === 3, 'meta.frameworks must list 3 frameworks')
  const legend = meta.statusLegend ?? {}
  for (const s of ['supported', 'partial', 'gap', 'org-only']) need(nonEmptyString(legend[s]), `meta.statusLegend.${s} missing`)

  // sources
  const sourceIds = new Set()
  const sourceUrls = new Map()
  need(Array.isArray(meta.sources) && meta.sources.length >= 10, 'meta.sources must be a non-empty array (>=10)')
  for (const [i, src] of (meta.sources ?? []).entries()) {
    need(nonEmptyString(src.id), `meta.sources[${i}].id missing`)
    need(nonEmptyString(src.title), `meta.sources[${i}].title missing`)
    need(nonEmptyString(src.url), `meta.sources[${i}].url missing`)
    need(nonEmptyString(src.kind), `meta.sources[${i}].kind missing`)
    if (sourceIds.has(src.id)) fail(`duplicate source id: ${src.id}`)
    sourceIds.add(src.id)
    if (nonEmptyString(src.url)) {
      if (!/^https:\/\//.test(src.url)) fail(`source ${src.id}: url must be https (${src.url})`)
      try {
        new URL(src.url)
      } catch {
        fail(`source ${src.id}: invalid URL ${src.url}`)
      }
      if (sourceUrls.has(src.url)) warn(`duplicate source url in ${src.id} and ${sourceUrls.get(src.url)}`)
      sourceUrls.set(src.url, src.id)
    }
  }

  // mappings
  const rows = mappingDoc.mappings
  if (!need(Array.isArray(rows), 'mappings must be an array')) return
  need(rows.length >= 20, `mappings must have >= 20 rows (got ${rows.length})`)
  const allowedKeys = ['id', 'title', 'dengbao', 'iso27001', 'soc2', 'capability', 'evidenceSource', 'gap', 'collection', 'artifact', 'status', 'ownerScope', 'sources']
  const requiredKeys = allowedKeys.slice()
  const idSet = new Set()
  const patterns = {
    dengbao: /^8\.1\.\d+(?:\.\d+)?(?:\s[a-z]\))?$/,
    iso27001: /^A\.\d+\.\d+$/,
    soc2: /^(?:CC|A|C|PI|P)\d+\.\d+$/,
  }
  const usedSources = new Set()
  const statusCounts = {}
  const controlSets = { dengbao: new Set(), iso27001: new Set(), soc2: new Set() }
  rows.forEach((row, i) => {
    const label = row?.id ? `mappings[${i}](${row.id})` : `mappings[${i}]`
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      fail(`${label}: not an object`)
      return
    }
    for (const k of requiredKeys) if (row[k] === undefined) fail(`${label}: missing required field "${k}"`)
    for (const k of Object.keys(row)) if (!allowedKeys.includes(k)) fail(`${label}: unknown field "${k}"`)
    if (!nonEmptyString(row.id)) fail(`${label}: id must be non-empty string`)
    if (idSet.has(row.id)) fail(`${label}: duplicate id`)
    idSet.add(row.id)
    if (!/^[A-Z]+-\d{2}$/.test(row.id ?? '')) fail(`${label}: id should match PREFIX-NN (e.g. IAM-01)`)
    for (const k of ['title', 'capability', 'evidenceSource', 'gap', 'collection', 'artifact', 'ownerScope']) {
      if (!nonEmptyString(row[k])) fail(`${label}: ${k} must be a non-empty string`)
    }
    if (!nonEmptyString(row.artifact)) fail(`${label}: artifact must be non-empty`)
    if (!(row.status in legend)) fail(`${label}: status "${row.status}" not in statusLegend`)
    else statusCounts[row.status] = (statusCounts[row.status] ?? 0) + 1
    for (const fw of ['dengbao', 'iso27001', 'soc2']) {
      if (!Array.isArray(row[fw]) || row[fw].length === 0) {
        fail(`${label}: ${fw} must be a non-empty array`)
        continue
      }
      for (const c of row[fw]) {
        if (!nonEmptyString(c)) fail(`${label}: ${fw} has empty control id`)
        else if (!patterns[fw].test(c)) fail(`${label}: ${fw} control id "${c}" has unexpected format`)
        else controlSets[fw].add(c)
      }
    }
    if (!Array.isArray(row.sources) || row.sources.length === 0) fail(`${label}: sources must be a non-empty array`)
    else {
      for (const s of row.sources) {
        if (!sourceIds.has(s)) fail(`${label}: unknown source id "${s}"`)
        else usedSources.add(s)
      }
    }
  })
  for (const src of sourceIds) if (!usedSources.has(src)) warn(`source "${src}" is not referenced by any mapping row`)
  stats.mapping = {
    rows: rows.length,
    sources: sourceIds.size,
    statusCounts,
    uniqueControls: { dengbao: controlSets.dengbao.size, iso27001: controlSets.iso27001.size, soc2: controlSets.soc2.size },
    frameworksCoveredInAllRows: rows.every((r) => ['dengbao', 'iso27001', 'soc2'].every((f) => Array.isArray(r[f]) && r[f].length > 0)),
  }
  ok(`${rows.length} rows; ${sourceIds.size} sources; controls: 等保 ${controlSets.dengbao.size}, ISO ${controlSets.iso27001.size}, SOC2 ${controlSets.soc2.size}; statuses ${JSON.stringify(statusCounts)}`)
})

// ---------------------------------------------------------------------------
// 2. CSV sync
// ---------------------------------------------------------------------------
section('control-mapping.csv', () => {
  const csvPath = join(ROOT, 'mapping', 'control-mapping.csv')
  if (!need(existsSync(csvPath), 'mapping/control-mapping.csv missing (run node tools/build-mapping.mjs)')) return
  if (!need(mappingDoc, 'cannot check CSV without valid YAML')) return
  const actual = readFileSync(csvPath, 'utf8')
  const expected = buildCsv(mappingDoc)
  need(actual === expected, 'CSV content differs from YAML-derived content (run node tools/build-mapping.mjs)')
  const parsed = parseCsv(actual)
  need(parsed.length >= 2, 'CSV has no data rows')
  need(canonicalJson(parsed[0]) === canonicalJson(MAPPING_HEADERS), 'CSV header does not match expected columns')
  const expectedRows = mappingRows(mappingDoc)
  need(parsed.length - 1 === expectedRows.length, `CSV row count ${parsed.length - 1} != YAML rows ${expectedRows.length}`)
  let mismatches = 0
  for (let i = 0; i < Math.min(parsed.length - 1, expectedRows.length); i++) {
    if (canonicalJson(parsed[i + 1]) !== canonicalJson(expectedRows[i].map((v) => (v === undefined || v === null ? '' : String(v))))) {
      mismatches++
      if (mismatches <= 3) fail(`CSV row ${i + 2} differs from YAML row`)
    }
  }
  if (mismatches > 3) fail(`${mismatches} CSV rows differ from YAML rows`)
  ok(`${parsed.length - 1} CSV rows match YAML (${MAPPING_HEADERS.length} columns)`)
})

// ---------------------------------------------------------------------------
// 3. Schema hygiene + positive/negative fixtures
// ---------------------------------------------------------------------------
let schema = null
let schemaDoc = null
section('audit-evidence-pack.schema.json', () => {
  const p = join(ROOT, 'schema', 'audit-evidence-pack.schema.json')
  if (!need(existsSync(p), 'schema/audit-evidence-pack.schema.json missing')) return
  schema = JSON.parse(readFileSync(p, 'utf8'))
  need(schema.$schema === 'https://json-schema.org/draft/2020-12/schema', '$schema must be draft 2020-12')
  need(nonEmptyString(schema.title), 'title missing')
  need(/TEMPLATE ONLY/.test(schema.description ?? '') && /not a certification/i.test(schema.description ?? ''), 'description must mark template/non-certification')
  const { problems, refCount } = checkSchemaHygiene(schema)
  for (const prob of problems) fail(`schema hygiene: ${prob}`)
  need(refCount > 0, 'schema has no $ref definitions?')
  const requiredTop = ['schemaVersion', 'packId', 'generatedAt', 'generator', 'organization', 'scope', 'classification', 'export', 'retention', 'integrity', 'events', 'controlCoverage', 'limitations']
  for (const k of requiredTop) need(schema.required?.includes(k), `top-level required missing "${k}"`)
  // Required event fields per task requirements
  const evProps = schema.$defs?.event?.properties ?? {}
  for (const k of ['eventId', 'principal', 'occurredAt', 'action', 'tool', 'parameters', 'result', 'approval', 'integrity', 'retention', 'source', 'recordedAt']) {
    need(k in evProps, `$defs.event.properties missing "${k}"`)
  }
  if (need(schemaDoc === null, '')) schemaDoc = schema
  // negative fixtures: mutate sample and expect schema rejection
  const samplePath = join(ROOT, 'examples', 'synthetic-evidence-pack.json')
  if (!existsSync(samplePath)) {
    fail('examples/synthetic-evidence-pack.json missing (cannot run negative fixtures)')
    return
  }
  const base = JSON.parse(readFileSync(samplePath, 'utf8'))
  const clones = () => JSON.parse(JSON.stringify(base))
  const negatives = []
  {
    const x = clones(); delete x.events[0].eventId; negatives.push(['missing eventId', x])
  }
  {
    const x = clones(); x.events[0].result.status = 'ok'; negatives.push(['invalid result.status', x])
  }
  {
    const x = clones(); delete x.integrity.signature; negatives.push(['missing signature', x])
  }
  {
    const x = clones(); x.events[6].approval.required = true; delete x.events[6].approval.approvalId; negatives.push(['required approval without approvalId', x])
  }
  {
    const x = clones(); x.events[5].tool = null; negatives.push(['tool_execution with null tool', x])
  }
  {
    const x = clones(); x.retention.retentionDays = 30; negatives.push(['retentionDays < 180', x])
  }
  {
    const x = clones(); x.unexpectedField = true; negatives.push(['unknown top-level field', x])
  }
  {
    const x = clones(); x.events[0].eventId = 'BAD-ID'; negatives.push(['bad eventId pattern', x])
  }
  {
    const x = clones(); x.events[0].parameters = { redacted: false }; negatives.push(['redacted=false without values/source', x])
  }
  {
    const x = clones(); x.events[0].extra = 1; negatives.push(['unknown event property', x])
  }
  let detected = 0
  for (const [name, bad] of negatives) {
    const errs = validateSchema(schema, bad)
    if (errs.length > 0) detected++
    else fail(`negative fixture "${name}" was NOT rejected by schema`)
  }
  ok(`schema hygiene ok (${refCount} refs); ${detected}/${negatives.length} negative fixtures rejected`)
})

// ---------------------------------------------------------------------------
// 4. Synthetic pack: schema + chain + signature + exports + coverage
// ---------------------------------------------------------------------------
section('examples/synthetic-evidence-pack.json', () => {
  const samplePath = join(ROOT, 'examples', 'synthetic-evidence-pack.json')
  if (!need(existsSync(samplePath), 'examples/synthetic-evidence-pack.json missing')) return
  let sample
  try {
    sample = JSON.parse(readFileSync(samplePath, 'utf8'))
  } catch (err) {
    fail(`sample is not valid JSON: ${err.message}`)
    return
  }
  if (schema) {
    const schemaErrors = validateSchema(schema, sample)
    for (const e of schemaErrors) fail(`schema: ${e}`)
    if (schemaErrors.length === 0) ok('sample validates against schema')
  }
  const result = verifyPack({ packPath: samplePath })
  for (const e of result.errors) fail(e)
  for (const w of result.warnings) warn(w)
  if (result.ok) ok(`chain + signature + export files verified; headHash=${result.summary.headHash}; events=${result.summary.eventCount}`)
  // extra: manifest copy equals sample; SHA256SUMS exists
  const exportDir = join(ROOT, 'examples', 'synthetic-export')
  const manifestPath = join(exportDir, 'manifest.json')
  if (existsSync(manifestPath)) {
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
    need(canonicalJson(manifest) === canonicalJson(sample), 'examples/synthetic-export/manifest.json differs from synthetic-evidence-pack.json')
  } else fail('examples/synthetic-export/manifest.json missing')
  need(existsSync(join(exportDir, 'SHA256SUMS')), 'examples/synthetic-export/SHA256SUMS missing')
  need(existsSync(join(exportDir, 'README.txt')), 'examples/synthetic-export/README.txt missing')
  stats.pack = {
    packId: sample.packId,
    events: sample.events?.length,
    controlCoverage: sample.controlCoverage?.length,
    limitations: sample.limitations?.length,
    headHash: sample.integrity?.chain?.headHash,
  }
})

// ---------------------------------------------------------------------------
// 4b. CLI-generated synthetic audit export (examples/synthetic-audit-export)
// ---------------------------------------------------------------------------
section('examples/synthetic-audit-export', () => {
  const dir = join(ROOT, 'examples', 'synthetic-audit-export')
  const manifestPath = join(dir, 'manifest.json')
  const fixturePath = join(ROOT, 'examples', 'synthetic-audit-records.json')
  if (!need(existsSync(fixturePath), 'examples/synthetic-audit-records.json missing')) return
  if (!need(existsSync(manifestPath), 'examples/synthetic-audit-export/manifest.json missing')) return
  let pack
  try {
    pack = JSON.parse(readFileSync(manifestPath, 'utf8'))
  } catch (err) {
    fail(`manifest.json is not valid JSON: ${err.message}`)
    return
  }
  for (const file of ['events.jsonl', 'README.txt', 'SHA256SUMS']) need(existsSync(join(dir, file)), `examples/synthetic-audit-export/${file} missing`)
  const result = verifyPack({ packPath: manifestPath })
  for (const e of result.errors) fail(e)
  for (const w of result.warnings) warn(w)
  if (result.ok) ok(`chain + signature + export files verified; headHash=${result.summary.headHash}; events=${result.summary.eventCount}`)
  need(Array.isArray(pack.events) && pack.events.length >= 10, 'synthetic audit export should contain >= 10 mapped events')
  need(pack.scope?.systems?.length === 1 && pack.scope.systems[0] === 'dsh-ee', 'synthetic audit export scope.systems should be ["dsh-ee"]')
  need(pack.events?.every((e) => e.source?.system === 'dsh-ee' && e.source?.recordType === 'audit_log'), 'all synthetic audit export events must be dsh-ee audit_log records')
  need(pack.limitations?.some((l) => /SYNTHETIC/i.test(l)), 'synthetic audit export must disclose synthetic data')
  need(pack.limitations?.some((l) => /web-session route|audit\.view/i.test(l)), 'synthetic audit export should disclose dsh-ee auth assumption')

  // The synthetic fixture deliberately contains free-text notes/reasons and fake
  // credentials; none of them may leak into the exported pack.
  let fixture = null
  try {
    fixture = JSON.parse(readFileSync(fixturePath, 'utf8'))
  } catch (err) {
    fail(`synthetic fixture invalid JSON: ${err.message}`)
  }
  const allText = ['manifest.json', 'events.jsonl', 'README.txt', 'SHA256SUMS']
    .filter((f) => existsSync(join(dir, f)))
    .map((f) => readFileSync(join(dir, f), 'utf8'))
    .join('\n')
  const forbidden = [
    fixture?.auth?.syntheticCookie,
    fixture?.auth?.syntheticToken,
    'Synthetic approval note',
    'Synthetic rejection note',
    'synthetic failed-login reason',
    'must be omitted',
  ].filter(Boolean)
  for (const needle of forbidden) {
    if (allText.includes(needle)) fail(`synthetic audit export leaked synthetic fixture value: ${needle}`)
  }
  need(!allText.includes('PRIVATE KEY'), 'synthetic audit export must not contain any private key material')
  stats.auditExport = {
    packId: pack.packId,
    events: pack.events?.length,
    controlCoverage: pack.controlCoverage?.length,
    limitations: pack.limitations?.length,
    headHash: pack.integrity?.chain?.headHash,
  }
})

// ---------------------------------------------------------------------------
// 5. source-field-mapping.yaml
// ---------------------------------------------------------------------------
section('schema/source-field-mapping.yaml', () => {
  const p = join(ROOT, 'schema', 'source-field-mapping.yaml')
  if (!need(existsSync(p), 'schema/source-field-mapping.yaml missing')) return
  const doc = parseYamlFile(readFileSync(p, 'utf8'), 'source-field-mapping.yaml')
  need(doc.schemaVersion === '0.1.0', 'schemaVersion must be "0.1.0"')
  need(doc.targetSchema === 'schema/audit-evidence-pack.schema.json', 'targetSchema must point at evidence pack schema')
  need(nonEmptyString(doc.description), 'description missing')
  const evProps = schema?.$defs?.event?.properties ?? {}
  const srcProps = schema?.$defs?.source?.properties ?? {}
  const catEnum = schema?.$defs?.action?.properties?.category?.enum ?? []
  const checkTargets = (target, label) => {
    const tokens = [...String(target).matchAll(/\b(event|source)\.([A-Za-z][A-Za-z0-9]*)/g)]
    for (const [, ns, field] of tokens) {
      if (ns === 'event' && !(field in evProps)) fail(`${label}: target event.${field} not in schema event properties`)
      if (ns === 'source' && !(field in srcProps)) fail(`${label}: target source.${field} not in schema source properties`)
    }
  }
  const ee = doc.eeAuditLogs
  need(ee && Array.isArray(ee.fields), 'eeAuditLogs.fields missing')
  const expectedEeFields = ['id', 'created_at', 'actor_id', 'actor_name', 'action', 'target', 'detail', 'ip', 'via', 'token_id', 'client']
  const eeFieldNames = new Set((ee?.fields ?? []).map((f) => f.sourceField))
  for (const f of expectedEeFields) if (!eeFieldNames.has(f)) fail(`eeAuditLogs.fields missing source field "${f}"`)
  for (const f of ee?.fields ?? []) {
    need(nonEmptyString(f.sourceField), 'eeAuditLogs field sourceField missing')
    need(nonEmptyString(f.target), `eeAuditLogs ${f.sourceField}: target missing`)
    need(['present', 'derived', 'missing'].includes(f.coverage), `eeAuditLogs ${f.sourceField}: coverage must be present|derived|missing`)
    checkTargets(f.target, `eeAuditLogs.${f.sourceField}`)
  }
  need(/outcome|成功|失败/.test(JSON.stringify(ee?.fields ?? [])) || Array.isArray(ee?.fields) && ee.fields.some((f) => /outcome/.test(f.sourceField)), 'eeAuditLogs must document the missing outcome column derivation')
  need(Array.isArray(ee?.gaps) && ee.gaps.length >= 4, 'eeAuditLogs.gaps should list source gaps (>=4)')
  const gapsText = (ee?.gaps ?? []).join(' ')
  for (const hint of [/fail|失败|漏记/i, /request.?id|追踪|trace/i, /哈希链|hash|WORM|锚定/i, /保留|retention/i]) {
    if (!hint.test(gapsText)) warn(`eeAuditLogs.gaps may not mention ${hint}`)
  }
  const aa = doc.dshApprovalEvents
  need(aa && Array.isArray(aa.fields), 'dshApprovalEvents.fields missing')
  const expectedApproval = ['event.type', 'event.seq', 'event.time', 'data.id', 'data.toolName', 'data.callId', 'data.reason', 'data.outcome']
  const aaFieldNames = new Set((aa?.fields ?? []).map((f) => f.sourceField))
  for (const f of expectedApproval) if (!aaFieldNames.has(f)) fail(`dshApprovalEvents.fields missing "${f}"`)
  for (const f of aa?.fields ?? []) checkTargets(f.target, `dshApprovalEvents.${f.sourceField}`)
  const aaGaps = (aa?.gaps ?? []).join(' ')
  for (const hint of [/arguments|参数/i, /open turn|回合/i, /allowed-once|一次性|grant/i, /deferred|未实现/i]) {
    if (!hint.test(aaGaps)) warn(`dshApprovalEvents.gaps may not mention ${hint}`)
  }
  need(Array.isArray(doc.collectorSuppliedFields?.fields) && doc.collectorSuppliedFields.fields.length >= 3, 'collectorSuppliedFields.fields missing')
  need(Array.isArray(doc.actionCategories?.rules) && doc.actionCategories.rules.length >= 10, 'actionCategories.rules should be populated')
  for (const r of doc.actionCategories?.rules ?? []) {
    if (!catEnum.includes(r.category)) fail(`actionCategories rule ${r.prefix}: category "${r.category}" not in schema enum`)
    need(nonEmptyString(r.prefix), 'actionCategories rule missing prefix')
  }
  for (const o of doc.actionCategories?.overrides ?? []) {
    if (!catEnum.includes(o.category)) fail(`actionCategories override ${o.action}: category "${o.category}" not in schema enum`)
  }
  const eeFields = ee?.fields?.length ?? 0
  const aaFields = aa?.fields?.length ?? 0
  stats.sourceMapping = { eeAuditLogFields: eeFields, approvalFields: aaFields, actionRules: doc.actionCategories?.rules?.length ?? 0, overrides: doc.actionCategories?.overrides?.length ?? 0 }
  ok(`dsh-ee audit_logs fields=${eeFields}; DSH approval fields=${aaFields}; action rules=${stats.sourceMapping.actionRules}; overrides=${stats.sourceMapping.overrides}`)
})

// ---------------------------------------------------------------------------
// 6. LTS checklist + policy consistency
// ---------------------------------------------------------------------------
section('lts/LTS-POLICY.md + lts-checklist.yaml', () => {
  const cp = join(ROOT, 'lts', 'lts-checklist.yaml')
  const pp = join(ROOT, 'lts', 'LTS-POLICY.md')
  const dp = join(ROOT, 'lts', 'cve-backport-drill.md')
  if (!need(existsSync(cp), 'lts/lts-checklist.yaml missing')) return
  need(existsSync(pp), 'lts/LTS-POLICY.md missing')
  need(existsSync(dp), 'lts/cve-backport-drill.md missing')
  const checklist = parseYamlFile(readFileSync(cp, 'utf8'), 'lts-checklist.yaml')
  need(checklist.schemaVersion === '0.1.0', 'checklist schemaVersion must be "0.1.0"')
  need(checklist.policy === 'lts/LTS-POLICY.md', 'checklist.policy must point to lts/LTS-POLICY.md')
  need(nonEmptyString(checklist.currentSnapshot?.date), 'currentSnapshot.date missing')
  need(/rc|pre-release|NOT LTS/i.test(JSON.stringify(checklist.currentSnapshot ?? {})), 'currentSnapshot should record that the current baseline is pre-release / not LTS-eligible')
  const phases = new Set((checklist.phases ?? []).map((p) => p.id))
  need(phases.size >= 5, 'checklist.phases should define >= 5 phases')
  const items = checklist.checklists
  if (!need(Array.isArray(items), 'checklists must be an array')) return
  need(items.length >= 20, `checklist should have >= 20 items (got ${items.length})`)
  const ids = new Set()
  const requiredItemKeys = ['id', 'phase', 'title', 'cadence', 'owner', 'blocking', 'command', 'expected', 'evidence', 'refs']
  const mappingSourceIds = new Set((mappingDoc?.meta?.sources ?? []).map((s) => s.id))
  const policyText = existsSync(pp) ? readFileSync(pp, 'utf8') : ''
  const drillText = existsSync(dp) ? readFileSync(dp, 'utf8') : ''
  const phaseCounts = {}
  for (const [i, item] of items.entries()) {
    const label = item?.id ? `checklist[${i}](${item.id})` : `checklist[${i}]`
    if (!item || typeof item !== 'object') {
      fail(`${label}: not an object`)
      continue
    }
    for (const k of requiredItemKeys) if (item[k] === undefined) fail(`${label}: missing "${k}"`)
    if (!/^[A-Z]+-\d{2}$/.test(item.id ?? '')) fail(`${label}: id should match PREFIX-NN`)
    if (ids.has(item.id)) fail(`${label}: duplicate id`)
    ids.add(item.id)
    if (!phases.has(item.phase)) fail(`${label}: phase "${item.phase}" not in phases`)
    phaseCounts[item.phase] = (phaseCounts[item.phase] ?? 0) + 1
    need(typeof item.blocking === 'boolean', `${label}: blocking must be boolean`)
    for (const k of ['title', 'cadence', 'owner', 'command', 'expected', 'evidence']) {
      if (!nonEmptyString(item[k])) fail(`${label}: ${k} must be non-empty string`)
    }
    if (!Array.isArray(item.refs) || item.refs.length === 0) fail(`${label}: refs must be non-empty array`)
    else for (const r of item.refs) if (!mappingSourceIds.has(r)) fail(`${label}: ref "${r}" not a known mapping source id`)
    if (policyText && !new RegExp(`\\b${item.id}\\b`).test(policyText)) fail(`${label}: id not present in lts/LTS-POLICY.md summary table`)
  }
  for (const required of ['LTS-01', 'CVE-01', 'CVE-05', 'SIGN-02', 'UPG-04', 'RB-03', 'EOL-01', 'EV-01']) {
    // verified transitively by policy presence, but keep explicit check that these IDs exist
    if (!ids.has(required)) fail(`required checklist id missing: ${required}`)
  }
  // Summary table in LTS-POLICY.md section 10 must list exactly the same IDs.
  const summaryIds = new Set([...policyText.matchAll(/^\|\s*((?:LTS|CVE|SIGN|UPG|RB|EOL|EV)-\d{2})\s*\|/gm)].map((m) => m[1]))
  if (summaryIds.size === 0) fail('LTS-POLICY.md summary checklist table not found (expected rows "| ID | ... |")')
  for (const id of ids) if (!summaryIds.has(id)) fail(`checklist id ${id} missing from LTS-POLICY.md summary table`)
  for (const id of summaryIds) if (!ids.has(id)) fail(`LTS-POLICY.md summary table lists ${id}, but checklist YAML has no such item`)
  const drillOk = /CVE-2026-150619/.test(drillText) && /nvd\.nist\.gov\/vuln\/detail\/CVE-2026-150619/.test(drillText)
  need(drillOk, 'cve-backport-drill.md must reference CVE-2026-150619 and its NVD URL')
  need(/不构成|not a certification|不是认证/i.test(policyText), 'LTS-POLICY.md must state template/non-certification boundary')
  need(/第二十三条/.test(policyText), 'LTS-POLICY.md should cite Cybersecurity Law Art. 23')
  stats.lts = { items: items.length, phases: phaseCounts, blocking: items.filter((i) => i.blocking === true).length }
  ok(`${items.length} checklist items across ${phases.size} phases (${stats.lts.blocking} blocking); all IDs present in LTS-POLICY.md; drill cites CVE-2026-150619`)
})

// ---------------------------------------------------------------------------
// 7. Links: markdown relative links + URL syntax
// ---------------------------------------------------------------------------
const allUrls = new Map() // url -> [where]
function recordUrl(url, where) {
  if (!/^https?:\/\//.test(url)) return
  const clean = url.replace(/[\\.,;:)\]]+$/, '')
  if (!allUrls.has(clean)) allUrls.set(clean, [])
  allUrls.get(clean).push(where)
}
function walkFiles(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    const st = statSync(p)
    if (st.isDirectory()) {
      if (name === 'node_modules' || name === '.git') continue
      walkFiles(p, out)
    } else out.push(p)
  }
  return out
}
section('links & URL syntax', () => {
  const mdPaths = [join(ROOT, 'README.md'), ...walkFiles(join(ROOT, 'docs')).filter((f) => f.endsWith('.md')), ...walkFiles(join(ROOT, 'lts')).filter((f) => f.endsWith('.md'))]
  let relativeChecked = 0
  let mdFound = 0
  const WORKSPACE_ROOT = resolve(ROOT, '..', '..', '..')
  for (const p of mdPaths) {
    if (!existsSync(p)) continue
    const rel = relative(ROOT, p)
    mdFound++
    const text = readFileSync(p, 'utf8')
    // markdown links [text](target)
    for (const m of text.matchAll(/\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
      let target = m[1].trim()
      if (target.startsWith('<') && target.endsWith('>')) target = target.slice(1, -1)
      if (/^(https?:|mailto:|#)/.test(target)) {
        if (/^https?:/.test(target)) recordUrl(target, rel)
        continue
      }
      if (target.startsWith('/')) { warn(`${rel}: absolute link "${target}" (prefer relative)`); continue }
      const filePart = target.split('#')[0]
      if (filePart === '') continue
      const resolved = resolve(dirname(p), filePart)
      relativeChecked++
      if (!existsSync(resolved)) fail(`${rel}: relative link target missing: ${target}`)
      else if (!resolved.startsWith(ROOT + '/') && resolved !== ROOT && !resolved.startsWith(WORKSPACE_ROOT + '/')) warn(`${rel}: link escapes workspace root: ${target}`)
    }
    // bare autolinks <https://...>
    for (const m of text.matchAll(/<(https?:\/\/[^>\s]+)>/g)) recordUrl(m[1], rel)
    // inline code-ish URLs in bare text: https://... (catch missed)
    for (const m of text.matchAll(/(?<![(<\w])https?:\/\/[^\s)<>"']+/g)) recordUrl(m[0], rel)
  }
  // URLs from YAML/JSON files
  for (const rel of ['mapping/control-mapping.yaml', 'schema/source-field-mapping.yaml', 'lts/lts-checklist.yaml', 'schema/audit-evidence-pack.schema.json', 'examples/synthetic-evidence-pack.json']) {
    const p = join(ROOT, rel)
    if (!existsSync(p)) continue
    const text = readFileSync(p, 'utf8')
    for (const m of text.matchAll(/https?:\/\/[^\s"'<>)]+/g)) recordUrl(m[0], rel)
  }
  let badSyntax = 0
  for (const [url, wheres] of allUrls) {
    try {
      const u = new URL(url)
      if (u.protocol !== 'https:') {
        fail(`non-https URL: ${url} (${wheres[0]})`)
        badSyntax++
      }
      if (url.includes(' ')) {
        fail(`URL contains space: ${url}`)
        badSyntax++
      }
    } catch {
      fail(`invalid URL syntax: ${url} (${wheres[0]})`)
      badSyntax++
    }
  }
  const sourceUrlSet = new Set((mappingDoc?.meta?.sources ?? []).map((s) => s.url))
  const allowedHosts = ['example.invalid', 'github.com', 'openstd.samr.gov.cn', 'www.iso.org', 'www.aicpa-cima.com', 'nvd.nist.gov', 'flk.npc.gov.cn', 'api.github.com', 'services.nvd.nist.gov', 'json-schema.org']
  const externalOnly = [...allUrls.keys()].filter((u) => {
    if (/https:\/\/\$|https:\/\/\{/.test(u)) return false
    try {
      return !allowedHosts.includes(new URL(u).hostname)
    } catch {
      return false
    }
  })
  for (const u of externalOnly) warn(`unexpected external host in docs: ${u}`)
  for (const u of sourceUrlSet) if (!allUrls.has(u)) warn(`source URL not linked in any markdown: ${u}`)
  stats.links = { markdownFiles: mdFound, relativeLinksChecked: relativeChecked, uniqueUrls: allUrls.size, badSyntax }
  ok(`${mdFound} markdown files; ${relativeChecked} relative links exist; ${allUrls.size} unique URLs with valid https syntax`)
})

// ---------------------------------------------------------------------------
// 8. README sections
// ---------------------------------------------------------------------------
section('README.md', () => {
  const p = join(ROOT, 'README.md')
  if (!need(existsSync(p), 'README.md missing')) return
  const text = readFileSync(p, 'utf8')
  const required = [
    ['控制项映射', /控制项映射|映射表/],
    ['审计证据包', /审计证据包|evidence pack/i],
    ['LTS 策略', /LTS/],
    ['validate', /validate\.mjs/],
    ['非认证声明', /不构成认证结论|不是认证结论/],
    ['合成数据/无客户数据', /合成数据|不采集客户数据|不碰客户数据/],
  ]
  for (const [name, re] of required) need(re.test(text), `README.md missing required content: ${name}`)
  for (const file of ['mapping/control-mapping.yaml', 'mapping/control-mapping.csv', 'schema/audit-evidence-pack.schema.json', 'lts/LTS-POLICY.md', 'lts/lts-checklist.yaml', 'lts/cve-backport-drill.md', 'docs/field-mapping.md', 'docs/evidence-methodology.md', 'docs/audit-export.md', 'examples/synthetic-evidence-pack.json', 'examples/synthetic-audit-export/manifest.json', 'scripts/verify-pack.mjs', 'scripts/audit-export.mjs', 'test/audit-export.test.mjs']) {
    need(text.includes(file), `README.md file map does not mention ${file}`)
  }
  ok('README present with required sections and file map')
})

// ---------------------------------------------------------------------------
// 8b. package.json scripts / bin for the executable audit export
// ---------------------------------------------------------------------------
section('package.json', () => {
  const p = join(ROOT, 'package.json')
  if (!need(existsSync(p), 'package.json missing')) return
  let pkg
  try {
    pkg = JSON.parse(readFileSync(p, 'utf8'))
  } catch (err) {
    fail(`package.json is not valid JSON: ${err.message}`)
    return
  }
  need(pkg.type === 'module', 'package.json type must be "module"')
  need(pkg.engines?.node === '>=24.9.0 <25', 'package.json engines.node should be ">=24.9.0 <25"')
  for (const script of ['validate', 'test', 'verify', 'verify:export', 'verify:audit-export', 'export:audit', 'build:audit-example']) {
    need(typeof pkg.scripts?.[script] === 'string' && pkg.scripts[script].length > 0, `package.json scripts.${script} missing`)
  }
  need(pkg.scripts?.test?.includes('node --test'), 'package.json scripts.test should run node --test')
  need(pkg.scripts?.['export:audit']?.includes('scripts/audit-export.mjs'), 'package.json scripts.export:audit should invoke scripts/audit-export.mjs')
  need(pkg.bin?.['dsh-ee-audit-export'] === 'scripts/audit-export.mjs', 'package.json bin.dsh-ee-audit-export missing')
  need(pkg.bin?.['dsh-ee-audit-validate'] === 'validate.mjs', 'package.json bin.dsh-ee-audit-validate missing')
  ok('package.json scripts and bin include executable audit export and tests')
})

// ---------------------------------------------------------------------------
// 9. Optional online reachability
// ---------------------------------------------------------------------------
async function checkOnline() {
  current = { name: 'online links', ok: true, details: [] }
  sections.push(current)
  const urls = [...allUrls.keys()].filter((u) => !u.startsWith('https://example.invalid/') && !/https:\/\/\$/.test(u))
  const queue = [...urls]
  const results = []
  const workers = Array.from({ length: 4 }, async () => {
    while (queue.length > 0) {
      const url = queue.shift()
      let status = 0
      let note = ''
      for (const method of ['HEAD', 'GET']) {
        try {
          const controller = new AbortController()
          const timer = setTimeout(() => controller.abort(), 15000)
          const res = await fetch(url, { method, redirect: 'follow', signal: controller.signal, headers: { 'user-agent': 'dsh-gap-mvp-link-check/0.1 (+offline template)' } })
          clearTimeout(timer)
          status = res.status
          try { await res.body?.cancel() } catch {}
          if (method === 'HEAD' && [400, 403, 405, 501].includes(status)) continue
          break
        } catch (err) {
          note = err.name === 'AbortError' ? 'timeout' : String(err.cause?.code ?? err.code ?? err.message)
        }
      }
      results.push({ url, status, note })
    }
  })
  await Promise.all(workers)
  let hardFail = 0
  let botBlocked = 0
  let netWarn = 0
  for (const r of results.sort((a, b) => a.url.localeCompare(b.url))) {
    if (r.status >= 200 && r.status < 400) {
      current.details.push(`OK ${r.status} ${r.url}`)
    } else if ([401, 403, 405, 429].includes(r.status)) {
      botBlocked++
      current.details.push(`WARN ${r.status} (bot-protected, verify manually) ${r.url}`)
      warnings.push(`[online] bot-protected ${r.status}: ${r.url}`)
    } else if (r.status === 404 || r.status === 410) {
      hardFail++
      current.details.push(`ERROR ${r.status} ${r.url}`)
      errors.push(`[online] ${r.status}: ${r.url}`)
    } else {
      netWarn++
      current.details.push(`WARN ${r.status || r.note || 'network'} ${r.url}`)
      warnings.push(`[online] unreachable (${r.status || r.note}): ${r.url}`)
    }
  }
  if (hardFail > 0) current.ok = false
  ok(`online: ${results.length} URLs; ${results.length - hardFail - botBlocked - netWarn} reachable; ${botBlocked} bot-protected; ${netWarn} network warnings; ${hardFail} hard failures`)
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------
if (ONLINE) await checkOnline()

if (JSON_OUT) {
  console.log(JSON.stringify({ ok: errors.length === 0, errors, warnings, sections, stats }, null, 2))
} else {
  for (const s of sections) {
    console.log(`\n[${s.ok ? 'PASS' : 'FAIL'}] ${s.name}`)
    for (const d of s.details) console.log(`  ${d}`)
  }
  console.log('\n--- summary ---')
  console.log(`mapping rows: ${stats.mapping?.rows ?? '?'} (等保 ${stats.mapping?.uniqueControls?.dengbao ?? '?'} / ISO ${stats.mapping?.uniqueControls?.iso27001 ?? '?'} / SOC2 ${stats.mapping?.uniqueControls?.soc2 ?? '?'} unique controls)`)
  console.log(`errors: ${errors.length}; warnings: ${warnings.length}`)
  if (errors.length > 0) {
    console.log('\nErrors:')
    for (const e of errors) console.log(`  - ${e}`)
    console.log('\nRESULT: FAIL')
  } else {
    console.log('\nRESULT: PASS')
  }
}
process.exit(errors.length === 0 ? 0 : 1)
