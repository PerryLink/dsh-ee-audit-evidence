#!/usr/bin/env node
/**
 * Regenerate the synthetic evidence pack + export directory.
 *
 * WARNING: this generates a fresh ephemeral Ed25519 key pair for the sample signature,
 * so re-running changes integrity.signature (and therefore manifest.json/SHA256SUMS).
 * The committed sample is already generated; normal validation does not need this script.
 * The "private key" is never written to disk. Synthetic data only — no customer data.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalJson, chainEvents, generateSigningKeyPair, sha256Hex, signPack } from '../lib/integrity.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const EXPORT_DIR = join(ROOT, 'examples', 'synthetic-export')
const PACK_PATH = join(ROOT, 'examples', 'synthetic-evidence-pack.json')

const PERIOD = { from: '2026-12-14T00:00:00Z', to: '2026-12-14T06:00:00Z' }
const RETENTION_DAYS = 1095
const RETAIN_UNTIL = new Date(Date.parse(PERIOD.to) + RETENTION_DAYS * 86400000).toISOString().replace(/\.000Z$/, 'Z')
const EVENT_RETENTION = { class: 'audit-evidence', retainUntil: RETAIN_UNTIL, legalHold: false }

const toolArgsHash = sha256Hex(canonicalJson({ argv: ['bash', '-lc', 'echo synthetic-drill'] }))

const events = [
  {
    eventId: 'ev_ee_audit_10231',
    occurredAt: '2026-12-14T01:02:11Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:1002', username: 'alice', displayName: 'Alice Zhang', department: 'Platform',
      authMethod: 'oidc', sourceIp: '10.20.0.15', client: 'web',
    },
    action: { category: 'authentication', verb: 'auth.login', description: 'dsh-ee 控制台登录成功（OIDC）' },
    tool: null,
    parameters: { redacted: true, summary: 'audit_logs.detail 为空；未记录口令、Cookie 或令牌', source: 'platform_record' },
    result: { status: 'success' },
    approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
    resource: { type: 'web-session', id: 'session:alice:web' },
    source: { system: 'dsh-ee', component: 'api/admin', productVersion: '0.1.0-lab', recordType: 'audit_log', recordId: '10231' },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_ee_audit_10277',
    occurredAt: '2026-12-14T02:15:40Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:2001', username: 'bob', displayName: 'Bob Li', department: 'Security',
      authMethod: 'oidc', sourceIp: '10.20.0.22', client: 'web',
    },
    action: { category: 'change_control', verb: 'review.approve', description: '插件包发布审核通过（dsh-ee 审核流程）' },
    tool: null,
    parameters: {
      redacted: true,
      values: { package: '@acme/legacy-oa', packageVersion: '1.2.3', scan: 'pass', license: 'Apache-2.0' },
      summary: '审核目标与扫描结论；不含凭据与源码内容',
      source: 'platform_record',
    },
    result: { status: 'success' },
    approval: {
      required: true, approvalId: 'audit:10277', policy: 'not-applicable', decision: 'approved',
      decidedBy: 'user:2001', decidedAt: '2026-12-14T02:15:40Z',
      reason: '扫描与许可证检查通过；批准发布到企业源',
    },
    resource: { type: 'package', id: '@acme/legacy-oa@1.2.3' },
    source: { system: 'dsh-ee', component: 'api/admin', productVersion: '0.1.0-lab', recordType: 'audit_log', recordId: '10277' },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_ee_audit_10312',
    occurredAt: '2026-12-14T03:05:09Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:1002', username: 'alice', displayName: 'Alice Zhang', department: 'Platform',
      authMethod: 'token', tokenId: 'tok_lab_0042', sourceIp: '10.20.0.31', client: 'local-ext',
    },
    action: { category: 'tool_execution', verb: 'local.call', description: '端侧扩展调用摘要上报（POST /api/local/audit）' },
    tool: {
      name: 'local:acme/legacy-oa/invoice.read', extension: 'acme/legacy-oa', version: '1.4.0',
      sandboxMode: 'not-applicable', approvalPolicy: 'not-applicable', target: 'invoice.read',
    },
    parameters: {
      redacted: true,
      values: { reported: 'local', harness: 'dsh', tool: 'invoice.read' },
      summary: '端侧扩展自报摘要；不带返回内容与业务参数（弱保证，见 limitations）',
      source: 'platform_record',
    },
    result: { status: 'success', durationMs: 842 },
    approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
    resource: { type: 'local-extension', id: 'acme/legacy-oa' },
    source: { system: 'dsh-ee', component: 'api/local', productVersion: '0.1.0-lab', recordType: 'audit_log', recordId: '10312' },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_dsh_ses_lab_7f3a_412',
    occurredAt: '2026-12-14T04:10:22Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:1002', username: 'alice', displayName: 'Alice Zhang', department: 'Platform',
      authMethod: 'os', sourceIp: '10.20.0.31', sessionId: 'ses_lab_7f3a',
    },
    action: { category: 'approval', verb: 'approval.requested', description: 'DSH 工具调用触发用户审批（approval/asked，log-only）' },
    tool: { name: 'bash', callId: 'call_01JLABTOOL0001', sandboxMode: 'workspace-write', approvalPolicy: 'ask' },
    parameters: {
      redacted: true,
      summary: 'approval/asked 事件不携带工具参数；参数需按 callId 关联会话中的工具调用事件（本包未包含该调用）',
      source: 'not_available',
    },
    result: { status: 'unknown' },
    approval: { required: true, approvalId: 'apr_lab_5c1d0e9a', policy: 'ask', decision: 'pending' },
    resource: { type: 'tool-call', id: 'call_01JLABTOOL0001' },
    source: {
      system: 'dsh-host', component: 'dsh-user-approval', productVersion: '0.3.0-rc.2',
      recordType: 'approval_event', recordId: 'ses_lab_7f3a#seq:412', sourceSeq: 412,
    },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_dsh_ses_lab_7f3a_413',
    occurredAt: '2026-12-14T04:10:41Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:1002', username: 'alice', displayName: 'Alice Zhang', department: 'Platform',
      authMethod: 'os', sourceIp: '10.20.0.31', sessionId: 'ses_lab_7f3a',
    },
    action: { category: 'approval', verb: 'approval.decided', description: '用户批准本次 bash 调用（approval/decided，allowed-once）' },
    tool: { name: 'bash', callId: 'call_01JLABTOOL0001', sandboxMode: 'workspace-write', approvalPolicy: 'ask' },
    parameters: {
      redacted: true,
      summary: '审批决定事件不含工具参数；reason 为审计说明文本，已不含敏感信息',
      source: 'not_available',
    },
    result: { status: 'success' },
    approval: {
      required: true, approvalId: 'apr_lab_5c1d0e9a', policy: 'ask', decision: 'allowed-once',
      decidedBy: 'user:1002', decidedAt: '2026-12-14T04:10:41Z', reason: 'run synthetic migration check script',
    },
    resource: { type: 'tool-call', id: 'call_01JLABTOOL0001' },
    source: {
      system: 'dsh-host', component: 'dsh-user-approval', productVersion: '0.3.0-rc.2',
      recordType: 'approval_event', recordId: 'ses_lab_7f3a#seq:413', sourceSeq: 413,
    },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_dsh_ses_lab_7f3a_414',
    occurredAt: '2026-12-14T04:10:43Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:1002', username: 'alice', displayName: 'Alice Zhang', department: 'Platform',
      authMethod: 'os', sourceIp: '10.20.0.31', sessionId: 'ses_lab_7f3a',
    },
    action: { category: 'tool_execution', verb: 'tool.execute', description: 'bash 工具执行结果（受 allowed-once 审批约束）' },
    tool: { name: 'bash', callId: 'call_01JLABTOOL0001', sandboxMode: 'workspace-write', approvalPolicy: 'ask' },
    parameters: {
      redacted: true,
      sha256: toolArgsHash,
      summary: '命令参数已脱敏，仅保留 canonical args 的 sha256；原始参数需按取证授权从会话日志提取',
      source: 'correlated_tool_call',
    },
    result: { status: 'success', durationMs: 1250 },
    approval: {
      required: true, approvalId: 'apr_lab_5c1d0e9a', policy: 'ask', decision: 'allowed-once',
      decidedBy: 'user:1002', decidedAt: '2026-12-14T04:10:41Z',
    },
    resource: { type: 'tool-call', id: 'call_01JLABTOOL0001' },
    source: {
      system: 'dsh-host', component: 'dsh-session', productVersion: '0.3.0-rc.2',
      recordType: 'session_event', recordId: 'ses_lab_7f3a#seq:414', sourceSeq: 414,
    },
    retention: { ...EVENT_RETENTION },
  },
  {
    eventId: 'ev_ee_audit_10355',
    occurredAt: '2026-12-14T05:30:00Z',
    recordedAt: '2026-12-14T06:00:30Z',
    principal: {
      type: 'user', id: 'user:2001', username: 'bob', displayName: 'Bob Li', department: 'Security',
      authMethod: 'oidc', sourceIp: '10.20.0.22', client: 'web',
    },
    action: { category: 'identity_management', verb: 'user.roles', description: '为用户 carol 分配只读审计员角色' },
    tool: null,
    parameters: {
      redacted: true,
      values: { targetUser: 'carol', roles: ['auditor'] },
      summary: '角色变更记录；不含凭据',
      source: 'platform_record',
    },
    result: { status: 'success' },
    approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
    resource: { type: 'user', id: 'user:1003' },
    source: { system: 'dsh-ee', component: 'api/admin', productVersion: '0.1.0-lab', recordType: 'audit_log', recordId: '10355' },
    retention: { ...EVENT_RETENTION },
  },
]

const chain = chainEvents(events, { chainId: 'lab-chain-20261214-01' })

const eventIds = events.map((e) => e.eventId)
const controlCoverage = [
  { framework: 'dengbao', controlId: '8.1.4.3 a)', eventIds: ['ev_ee_audit_10231', 'ev_ee_audit_10312', 'ev_dsh_ses_lab_7f3a_414', 'ev_ee_audit_10355'], note: 'dsh-ee 控制面审计 + 端侧扩展摘要 + DSH 工具执行；DSH 主机侧覆盖仍不完整（见 limitations）。' },
  { framework: 'dengbao', controlId: '8.1.4.3 b)', eventIds: ['ev_ee_audit_10231', 'ev_ee_audit_10312', 'ev_dsh_ses_lab_7f3a_412', 'ev_dsh_ses_lab_7f3a_413', 'ev_dsh_ses_lab_7f3a_414'] },
  { framework: 'dengbao', controlId: '8.1.7.3 b)', eventIds: ['ev_ee_audit_10277', 'ev_dsh_ses_lab_7f3a_412', 'ev_dsh_ses_lab_7f3a_413'], note: 'dsh-ee 发布审核 + DSH 工具审批成对事件。' },
  { framework: 'iso27001', controlId: 'A.8.15', eventIds: eventIds, note: '本包全部事件均属日志记录证据。' },
  { framework: 'iso27001', controlId: 'A.8.32', eventIds: ['ev_ee_audit_10277', 'ev_dsh_ses_lab_7f3a_413'], note: '变更/审批留痕。' },
  { framework: 'soc2', controlId: 'CC7.2', eventIds: ['ev_ee_audit_10231', 'ev_ee_audit_10312', 'ev_dsh_ses_lab_7f3a_414'] },
  { framework: 'soc2', controlId: 'CC8.1', eventIds: ['ev_ee_audit_10277', 'ev_dsh_ses_lab_7f3a_412', 'ev_dsh_ses_lab_7f3a_413', 'ev_ee_audit_10355'] },
]

const eventsJsonl = events.map((e) => JSON.stringify(e)).join('\n') + '\n'
const readmeTxt = [
  'DSH / dsh-ee synthetic audit evidence export (TEMPLATE — SYNTHETIC DATA ONLY)',
  '',
  'Package contents (this directory):',
  '  manifest.json   Signed evidence pack (schema: audit-evidence-pack 0.1.0)',
  '  events.jsonl    One normalized evidence event per line (same order as manifest.events)',
  '  README.txt      This file',
  '  SHA256SUMS      sha256sum -c SHA256SUMS',
  '',
  'Verification (run from the enterprise MVP root):',
  '  node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json',
  '  node scripts/verify-pack.mjs examples/synthetic-export/manifest.json',
  '',
  'Chain and signature:',
  '  chainId : lab-chain-20261214-01',
  '  events  : 7',
  '  headHash: ' + chain.headHash,
  '  signature: Ed25519 (embedded lab public key; production must pin the key out of band)',
  '',
  'WARNING: synthetic lab data only; no customer data. This pack is NOT a certification,',
  'audit opinion, or proof that source records were authentic. The hash chain was computed',
  'at export time and only proves the pack has not changed since export.',
  '',
].join('\n')

const exportDir = join(ROOT, 'examples', 'synthetic-export')
mkdirSync(exportDir, { recursive: true })

const pack = {
  schemaVersion: '0.1.0',
  packType: 'audit-evidence-pack',
  packId: 'ep_20261214_lab0001',
  generatedAt: '2026-12-14T06:10:00Z',
  generator: {
    name: 'dsh-audit-evidence-mvp', version: '0.1.0', runId: 'lab-run-20261214-01',
    operator: 'lab-operator', tool: 'tools/build-example.mjs',
  },
  organization: {
    name: 'Synthetic Lab Organization (fictional)', tenantId: 'lab-tenant-001', environment: 'lab',
    contact: 'security-lab@example.invalid',
  },
  scope: {
    description: 'Synthetic lab drill: dsh-ee control-plane audit logs + DSH host approval/session events; no customer data.',
    systems: ['dsh', 'dsh-ee'],
    hosts: ['ee-lab-01.internal', 'dsh-lab-01.internal'],
    period: { from: PERIOD.from, to: PERIOD.to },
    frameworks: ['GB/T 22239-2019 L3 (general requirements)', 'ISO/IEC 27001:2022 Annex A', 'SOC 2 TSC (2017, 2022 PoF)'],
    exclusions: ['physical and HR controls (organisational evidence only)', 'network/endpoint telemetry and EDR data', 'production systems and customer data'],
  },
  classification: 'internal',
  export: {
    format: 'jsonl+json',
    packageFormat: 'tar.gz',
    encoding: 'UTF-8',
    compression: 'gzip',
    redaction: {
      applied: true,
      profile: 'default-v1',
      rules: ['no-secrets', 'no-tokens', 'no-passwords', 'no-raw-tool-args', 'allowlist-detail-values', 'ip-retained-for-lab-only'],
    },
    files: [
      { path: 'events.jsonl', role: 'events', sha256: sha256Hex(eventsJsonl), bytes: Buffer.byteLength(eventsJsonl, 'utf8') },
      { path: 'README.txt', role: 'readme', sha256: sha256Hex(readmeTxt), bytes: Buffer.byteLength(readmeTxt, 'utf8') },
    ],
  },
  retention: {
    policyId: 'ret-audit-evidence-v1',
    class: 'audit-evidence',
    retentionDays: RETENTION_DAYS,
    retainUntil: RETAIN_UNTIL,
    legalHold: false,
    basis: [
      'PRC Cybersecurity Law (2025 amendment) Art. 23(3): retain related network logs for at least six months (180 days)',
      'GB/T 22239-2019 8.1.4.3 c) / 8.1.5.4 d): protect audit records, back up, and retain per legal requirements',
      'Suggested enterprise evidence-pack retention: 3 years (1095 days) for audit cycles; adjust to legal/regulatory obligations',
    ],
    disposalMethod: 'After retainUntil and absent legal hold: approved disposal ticket, cryptographic erase of encrypted copies/media, certificate of destruction; underlying audit logs may need longer statutory retention.',
  },
  integrity: {
    chain,
    signature: null, // filled by signPack
    verification: {
      command: 'node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json',
      notes: 'verify-pack.mjs re-validates the schema, event hash chain, Ed25519 signature, export file hashes and SHA256SUMS; it does not prove source authenticity.',
    },
  },
  events,
  controlCoverage,
  limitations: [
    'SYNTHETIC LAB DATA ONLY: all principals, hosts, ids and events are fictional; no customer data, real tokens, or production logs are included.',
    'TEMPLATE, NOT A CERTIFICATION: this pack and control mapping are evidence-preparation templates; they are not a 等保测评 conclusion, ISO 27001 certification, SOC 2 report, or legal opinion.',
    'Export-time hash chain only: the SHA-256 chain + Ed25519 signature prove the pack has not changed since export; they do not prove source records were authentic or complete.',
    'Source completeness is not guaranteed: dsh-ee audit writes fail open (only logged) and POST /api/local/audit is a weak-reporting local-extension call; missing events are possible.',
    'DSH approval/asked and approval/decided are log-only per-session events and carry no tool arguments; parameters require correlation by callId to tool call events (events 412/413 record parameters as not_available).',
    'No request/trace id spans dsh-ee and DSH; cross-system correlation is time + principal based and best-effort.',
    'Clock trust: timestamps depend on host NTP; dsh-ee multi-instance TTL/rate-limit logic explicitly relies on clock sync; this lab assumes synchronized clocks.',
    'IP addresses are recorded as observed; dsh-ee derives client IP from the last X-Forwarded-For hop only when the peer is loopback/private, so reverse-proxy misconfiguration can record the proxy IP.',
    'dsh-ee audit_logs has no explicit outcome column; result.status is derived (see docs/field-mapping.md); approval/asked is represented with pending/unknown until its paired decided event.',
    'The Ed25519 public key is embedded for offline verification and was generated ephemerally for this synthetic sample; production verifiers MUST pin the public key out of band and protect the private key (HSM/offline custody).',
    'Retention: 1095 days is a suggested evidence-pack retention; PRC Cybersecurity Law (2025 amendment) Art. 23(3) sets a 180-day floor for related network logs; adjust to your legal/regulatory obligations.',
    'dsh-ee docs/architecture.md §6 says there are no metrics while docs/operations.md §7.1 documents opt-in /metrics; verify against the deployed version before relying on metrics evidence.',
  ],
}

// Sign (ephemeral key pair; private key not persisted).
const { privateKeyPem, publicKeyPem } = generateSigningKeyPair()
const signed = signPack(pack, privateKeyPem, { keyId: 'lab-ephemeral-2026-12-14', signedAt: '2026-12-14T06:10:00Z' })
void publicKeyPem

const manifestText = JSON.stringify(signed, null, 2) + '\n'
writeFileSync(PACK_PATH, manifestText, 'utf8')
writeFileSync(join(exportDir, 'events.jsonl'), eventsJsonl, 'utf8')
writeFileSync(join(exportDir, 'README.txt'), readmeTxt, 'utf8')
writeFileSync(join(exportDir, 'manifest.json'), manifestText, 'utf8')

const sums = [
  `${sha256Hex(readFileSync(join(exportDir, 'manifest.json')))}  manifest.json`,
  `${sha256Hex(eventsJsonl)}  events.jsonl`,
  `${sha256Hex(readmeTxt)}  README.txt`,
].join('\n') + '\n'
writeFileSync(join(exportDir, 'SHA256SUMS'), sums, 'utf8')

console.log(`wrote ${PACK_PATH}`)
console.log(`wrote ${join(exportDir, 'manifest.json')}`)
console.log(`wrote ${join(exportDir, 'events.jsonl')} (${events.length} events)`)
console.log(`wrote ${join(exportDir, 'README.txt')}`)
console.log(`wrote ${join(exportDir, 'SHA256SUMS')}`)
console.log(`headHash=${signed.integrity.chain.headHash}`)
