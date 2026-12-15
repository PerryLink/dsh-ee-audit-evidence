#!/usr/bin/env node
/**
 * Regenerate examples/synthetic-audit-export/ using the real CLI against the
 * local mock dsh-ee server and the synthetic fixture.
 *
 * WARNING: the CLI uses an ephemeral Ed25519 key for the example signature, so
 * re-running this script changes integrity.signature / manifest.json / SHA256SUMS.
 * The committed example is self-consistent; normal validation does not need to
 * re-run this builder. Synthetic data only — no customer data or real credentials.
 */

import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { startMockEeServer } from './mock-ee-server.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT_REL = 'examples/synthetic-audit-export'

function run(command, args, { cwd, env } = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { cwd, env: env ?? process.env })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => (stdout += chunk))
    child.stderr.on('data', (chunk) => (stderr += chunk))
    child.on('close', (code) => resolve({ code, stdout, stderr }))
  })
}

async function main() {
  const mock = await startMockEeServer({ authMode: 'cookie' })
  try {
    const cliArgs = [
      'scripts/audit-export.mjs',
      '--base-url',
      mock.baseUrl,
      '--out',
      OUT_REL,
      '--since',
      '2026-12-14T00:00:00Z',
      '--page-size',
      '3',
      '--export-time',
      '2026-12-14T06:10:00Z',
      '--pack-id',
      'ep_20261214_audit001',
      '--run-id',
      'audit-run-20261214-01',
      '--org-name',
      'Synthetic Lab Organization (fictional)',
      '--tenant-id',
      'lab-tenant-001',
      '--environment',
      'lab',
      '--contact',
      'security-lab@example.invalid',
      '--host-label',
      'ee-lab-01.internal',
      '--operator',
      'lab-operator',
      '--key-id',
      'lab-ephemeral-2026-12-14',
      '--classification',
      'internal',
      '--limitation',
      'SYNTHETIC LAB DATA ONLY: all principals, hosts, ids and events are fictional; no customer data, real tokens, or production logs are included.',
      '--limitation',
      'TEMPLATE, NOT A CERTIFICATION: this pack is an evidence-preparation example; it is not a 等保测评 conclusion, ISO 27001 certification, SOC 2 report, or legal opinion.',
      '--force',
    ]
    // Start from a clean DSH_EE_* environment so this builder is reproducible
    // regardless of the operator's shell/secret-manager variables.
    const env = {}
    for (const [key, value] of Object.entries(process.env)) {
      if (!key.startsWith('DSH_EE_')) env[key] = value
    }
    env.DSH_EE_COOKIE = mock.expectedCookie
    const exportRun = await run(process.execPath, cliArgs, { cwd: ROOT, env })
    process.stdout.write(exportRun.stdout)
    process.stderr.write(exportRun.stderr)
    if (exportRun.code !== 0) {
      console.error(`build-audit-export-example: audit-export exited with ${exportRun.code}`)
      process.exitCode = exportRun.code ?? 1
      return
    }

    // Guard: no synthetic credential or dropped free-text value may appear in the export.
    const forbidden = [
      mock.expectedCookie,
      mock.expectedToken,
      'Synthetic approval note',
      'Synthetic rejection note',
      'synthetic failed-login reason',
    ]
    for (const file of ['manifest.json', 'events.jsonl', 'README.txt', 'SHA256SUMS']) {
      const text = readFileSync(join(ROOT, OUT_REL, file), 'utf8')
      for (const needle of forbidden) {
        if (text.includes(needle)) {
          console.error(`build-audit-export-example: forbidden test value leaked into ${file}`)
          process.exitCode = 1
          return
        }
      }
    }

    const verify = await run(process.execPath, ['scripts/verify-pack.mjs', `${OUT_REL}/manifest.json`], { cwd: ROOT })
    process.stdout.write(verify.stdout)
    process.stderr.write(verify.stderr)
    if (verify.code !== 0) {
      console.error(`build-audit-export-example: verify-pack exited with ${verify.code}`)
      process.exitCode = verify.code ?? 1
      return
    }
    console.log(`build-audit-export-example: wrote ${OUT_REL}/ (manifest.json, events.jsonl, README.txt, SHA256SUMS)`)
  } finally {
    await mock.close()
  }
}

await main()
