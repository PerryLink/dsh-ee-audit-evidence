#!/usr/bin/env node
/**
 * Offline verifier for a DSH / dsh-ee audit evidence pack.
 *
 * Usage:
 *   node scripts/verify-pack.mjs <pack.json> [--export-dir <dir>] [--mapping <yaml>]
 *                                [--schema <schema.json>] [--receipt <receipt.json>] [--json]
 *
 * Verifies: JSON Schema, event hash chain, Ed25519 signature, export files
 * (sha256/bytes), events.jsonl vs manifest.events, manifest.json copy, SHA256SUMS,
 * retention/time bounds, unique ids, and controlCoverage against the mapping.
 *
 * It does NOT prove source-record authenticity or completeness. Exit 0 = valid.
 */

import { writeFileSync } from 'node:fs'
import { verifyPack } from '../lib/verify-pack-core.mjs'

function parseArgs(argv) {
  const args = { pack: null, exportDir: null, mapping: null, schema: null, receipt: null, json: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--export-dir') args.exportDir = argv[++i]
    else if (a === '--mapping') args.mapping = argv[++i]
    else if (a === '--schema') args.schema = argv[++i]
    else if (a === '--receipt') args.receipt = argv[++i]
    else if (a === '--json') args.json = true
    else if (a === '--help' || a === '-h') args.help = true
    else if (!a.startsWith('--') && !args.pack) args.pack = a
    else throw new Error(`unknown argument: ${a}`)
  }
  return args
}

function main() {
  let args
  try {
    args = parseArgs(process.argv.slice(2))
  } catch (err) {
    console.error(err.message)
    process.exit(2)
  }
  if (args.help || !args.pack) {
    console.log('Usage: node scripts/verify-pack.mjs <pack.json> [--export-dir <dir>] [--mapping <yaml>] [--receipt <file>] [--json]')
    process.exit(args.help ? 0 : 2)
  }
  const result = verifyPack({ packPath: args.pack, exportDir: args.exportDir, mappingPath: args.mapping, schemaPath: args.schema })
  if (args.receipt) {
    writeFileSync(args.receipt, JSON.stringify(result.receipt, null, 2) + '\n', 'utf8')
  }
  if (args.json) {
    console.log(JSON.stringify(result, null, 2))
  } else {
    console.log(`pack: ${args.pack}`)
    for (const [name, ok] of Object.entries(result.checks)) console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`)
    for (const w of result.warnings) console.log(`WARN ${w}`)
    for (const e of result.errors) console.log(`ERROR ${e}`)
    if (result.summary.packId) {
      console.log(`packId=${result.summary.packId} events=${result.summary.eventCount} headHash=${result.summary.headHash} keyId=${result.summary.keyId}`)
    }
    if (result.receipt) {
      console.log(`checked at ${result.receipt.verifiedAt}; export dir ${result.receipt.exportDir}; export files ${result.receipt.exportFilesChecked}`)
    }
    console.log(result.ok ? 'RESULT: VALID' : 'RESULT: INVALID')
  }
  process.exit(result.ok ? 0 : 1)
}

main()
