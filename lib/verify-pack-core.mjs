/**
 * Shared evidence-pack verification used by scripts/verify-pack.mjs and validate.mjs.
 * Checks schema, event hash chain, Ed25519 signature, export files, SHA256SUMS,
 * manifest copy, retention/time bounds and control-coverage mapping.
 */

import { existsSync, readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalJson, sha256File, sha256Hex, verifyEventChain, verifyPackSignature } from './integrity.mjs'
import { validateSchema } from './json-schema-lite.mjs'
import { parseYamlFile } from './mini-yaml.mjs'

export const ENTERPRISE_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
export const DEFAULT_SCHEMA = join(ENTERPRISE_ROOT, 'schema', 'audit-evidence-pack.schema.json')
export const DEFAULT_MAPPING = join(ENTERPRISE_ROOT, 'mapping', 'control-mapping.yaml')

function parseSha256Sums(text) {
  const entries = []
  for (const raw of text.replace(/\r\n?/g, '\n').split('\n')) {
    if (raw.trim() === '') continue
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(raw)
    if (!m) throw new Error(`bad SHA256SUMS line: ${raw}`)
    entries.push({ sha256: m[1], path: m[2].trim() })
  }
  return entries
}

export function resolveExportDir(packPath, exportDir) {
  if (exportDir) return resolve(exportDir)
  const dir = dirname(resolve(packPath))
  const candidates = [dir, join(dir, 'synthetic-export')]
  for (const c of candidates) {
    if (existsSync(c) && existsSync(join(c, 'events.jsonl'))) return c
  }
  return dir
}

/**
 * @param {{packPath: string, exportDir?: string, mappingPath?: string, schemaPath?: string}} opts
 */
export function verifyPack(opts) {
  const packPath = resolve(opts.packPath)
  const schemaPath = opts.schemaPath ? resolve(opts.schemaPath) : DEFAULT_SCHEMA
  const mappingPath = opts.mappingPath ? resolve(opts.mappingPath) : DEFAULT_MAPPING
  const errors = []
  const warnings = []
  const checks = {}
  const summary = {}

  let pack
  try {
    pack = JSON.parse(readFileSync(packPath, 'utf8'))
  } catch (err) {
    return { ok: false, errors: [`cannot read pack JSON: ${err.message}`], warnings, checks, summary, receipt: null }
  }

  // 1) Schema validation
  const schema = JSON.parse(readFileSync(schemaPath, 'utf8'))
  const schemaErrors = validateSchema(schema, pack)
  checks.schema = schemaErrors.length === 0
  for (const e of schemaErrors) errors.push(`schema: ${e}`)

  // 2) Event chain
  const chainErrors = Array.isArray(pack.events) && pack.integrity?.chain
    ? verifyEventChain(pack.events, pack.integrity.chain)
    : ['events or integrity.chain missing']
  checks.chain = chainErrors.length === 0
  for (const e of chainErrors) errors.push(`chain: ${e}`)

  // 3) Signature
  const sigErrors = verifyPackSignature(pack)
  checks.signature = sigErrors.length === 0
  for (const e of sigErrors) errors.push(`signature: ${e}`)

  // 4) Semantic / cross-field checks
  const semanticErrors = []
  if (Array.isArray(pack.events)) {
    const ids = new Set()
    const from = Date.parse(pack.scope?.period?.from ?? '')
    const to = Date.parse(pack.scope?.period?.to ?? '')
    for (const [i, ev] of pack.events.entries()) {
      if (ids.has(ev?.eventId)) semanticErrors.push(`events[${i}]: duplicate eventId ${ev?.eventId}`)
      ids.add(ev?.eventId)
      const t = Date.parse(ev?.occurredAt ?? '')
      if (Number.isFinite(from) && Number.isFinite(to) && Number.isFinite(t)) {
        if (t < from || t > to) semanticErrors.push(`events[${i}]: occurredAt ${ev.occurredAt} outside scope period`)
      }
      if (ev?.retention && Number.isFinite(to)) {
        const ru = Date.parse(ev.retention.retainUntil)
        if (Number.isFinite(ru) && ru <= to) semanticErrors.push(`events[${i}]: retention.retainUntil is not after period end`)
      }
      if (ev?.approval?.required === true && !ev.approval.approvalId) {
        semanticErrors.push(`events[${i}]: approval.required=true without approvalId`)
      }
    }
    if (ids.size !== pack.events.length) semanticErrors.push('eventIds are not unique')
  }
  if (pack.scope?.period && pack.retention) {
    const to = Date.parse(pack.scope.period.to)
    const ru = Date.parse(pack.retention.retainUntil)
    if (Number.isFinite(to) && Number.isFinite(ru) && ru <= to) semanticErrors.push('retention.retainUntil is not after scope.period.to')
  }
  checks.semantics = semanticErrors.length === 0
  for (const e of semanticErrors) errors.push(`semantic: ${e}`)

  // 5) Control coverage vs mapping
  const coverageErrors = []
  if (!existsSync(mappingPath)) {
    warnings.push(`mapping file not found, coverage unchecked: ${mappingPath}`)
  } else {
    let doc
    try {
      doc = parseYamlFile(readFileSync(mappingPath, 'utf8'), basename(mappingPath))
    } catch (err) {
      coverageErrors.push(`cannot parse mapping: ${err.message}`)
    }
    if (doc && Array.isArray(pack.controlCoverage)) {
      const eventIds = new Set((pack.events ?? []).map((e) => e.eventId))
      const FIELDS = { dengbao: 'dengbao', iso27001: 'iso27001', soc2: 'soc2' }
      for (const [i, cov] of pack.controlCoverage.entries()) {
        const field = FIELDS[cov.framework]
        if (!field) {
          coverageErrors.push(`controlCoverage[${i}]: unknown framework ${cov.framework}`)
          continue
        }
        const found = (doc.mappings ?? []).some((row) => Array.isArray(row[field]) && row[field].includes(cov.controlId))
        if (!found) coverageErrors.push(`controlCoverage[${i}]: controlId "${cov.controlId}" not found in mapping for ${cov.framework}`)
        for (const id of cov.eventIds ?? []) {
          if (!eventIds.has(id)) coverageErrors.push(`controlCoverage[${i}]: eventId "${id}" not present in events`)
        }
        const dup = new Set(cov.eventIds ?? [])
        if (dup.size !== (cov.eventIds ?? []).length) coverageErrors.push(`controlCoverage[${i}]: duplicate eventIds`)
      }
    }
  }
  checks.controlCoverage = coverageErrors.length === 0
  for (const e of coverageErrors) errors.push(`coverage: ${e}`)

  // 6) Export files, manifest copy, SHA256SUMS
  const exportErrors = []
  const exportDir = resolveExportDir(packPath, opts.exportDir)
  let filesChecked = 0
  const listed = Array.isArray(pack.export?.files) ? pack.export.files : []
  for (const f of listed) {
    const p = join(exportDir, f.path)
    if (!existsSync(p)) {
      exportErrors.push(`export file missing: ${f.path} (looked in ${exportDir})`)
      continue
    }
    const actualHash = sha256File(p)
    const bytes = readFileSync(p).length
    if (actualHash !== f.sha256) exportErrors.push(`export file hash mismatch: ${f.path}`)
    if (bytes !== f.bytes) exportErrors.push(`export file size mismatch: ${f.path} (${bytes} != ${f.bytes})`)
    filesChecked++
  }
  if (listed.length === 0) exportErrors.push('export.files is empty')
  const eventsJsonlPath = join(exportDir, 'events.jsonl')
  if (existsSync(eventsJsonlPath)) {
    try {
      const lines = readFileSync(eventsJsonlPath, 'utf8').split('\n').filter((l) => l.trim() !== '')
      const parsed = lines.map((l) => JSON.parse(l))
      if (canonicalJson(parsed) !== canonicalJson(pack.events)) exportErrors.push('events.jsonl does not match manifest.events')
    } catch (err) {
      exportErrors.push(`events.jsonl is not valid JSONL: ${err.message}`)
    }
  } else {
    exportErrors.push(`events.jsonl missing from export dir: ${exportDir}`)
  }
  const manifestPath = join(exportDir, 'manifest.json')
  if (existsSync(manifestPath) && resolve(manifestPath) !== packPath) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
      if (canonicalJson(manifest) !== canonicalJson(pack)) exportErrors.push('export manifest.json does not match pack')
    } catch (err) {
      exportErrors.push(`export manifest.json invalid: ${err.message}`)
    }
  }
  const sumsPath = join(exportDir, 'SHA256SUMS')
  if (existsSync(sumsPath)) {
    try {
      const entries = parseSha256Sums(readFileSync(sumsPath, 'utf8'))
      for (const entry of entries) {
        const p = join(exportDir, entry.path)
        if (!existsSync(p)) {
          exportErrors.push(`SHA256SUMS lists missing file: ${entry.path}`)
          continue
        }
        if (sha256File(p) !== entry.sha256) exportErrors.push(`SHA256SUMS hash mismatch: ${entry.path}`)
      }
      const listedPaths = new Set(entries.map((e) => e.path))
      for (const f of listed) {
        if (!listedPaths.has(f.path)) exportErrors.push(`SHA256SUMS does not cover export file: ${f.path}`)
      }
    } catch (err) {
      exportErrors.push(`SHA256SUMS invalid: ${err.message}`)
    }
  } else {
    warnings.push(`SHA256SUMS not found in export dir: ${exportDir}`)
  }
  checks.export = exportErrors.length === 0
  for (const e of exportErrors) errors.push(`export: ${e}`)

  summary.packId = pack.packId
  summary.headHash = pack.integrity?.chain?.headHash ?? null
  summary.keyId = pack.integrity?.signature?.keyId ?? null
  summary.eventCount = Array.isArray(pack.events) ? pack.events.length : 0
  summary.exportDir = exportDir
  summary.exportFilesChecked = filesChecked
  summary.checks = checks

  const ok = errors.length === 0
  const receipt = {
    receiptVersion: '0.1.0',
    verifiedAt: new Date().toISOString(),
    packPath,
    packId: summary.packId,
    headHash: summary.headHash,
    keyId: summary.keyId,
    eventCount: summary.eventCount,
    exportDir,
    exportFilesChecked: filesChecked,
    checks,
    warnings,
    errors,
    ok,
  }
  return { ok, errors, warnings, checks, summary, receipt }
}
