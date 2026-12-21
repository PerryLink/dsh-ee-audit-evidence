#!/usr/bin/env node
/**
 * Generate mapping/control-mapping.csv from mapping/control-mapping.yaml.
 * Usage:
 *   node tools/build-mapping.mjs          # write CSV
 *   node tools/build-mapping.mjs --check  # exit 1 if CSV differs (no write)
 */

import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseYamlFile } from '../lib/mini-yaml.mjs'
import { encodeCsv, parseCsv } from '../lib/csv.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
export const HEADERS = [
  'id', 'title', 'dengbao', 'iso27001', 'soc2', 'capability', 'evidenceSource',
  'gap', 'collection', 'artifact', 'status', 'ownerScope', 'sources',
]
const LIST_FIELDS = new Set(['dengbao', 'iso27001', 'soc2', 'sources'])
const SCALAR_FIELDS = HEADERS.filter((h) => !LIST_FIELDS.has(h))

export function loadMapping() {
  const yamlPath = join(ROOT, 'mapping', 'control-mapping.yaml')
  return parseYamlFile(readFileSync(yamlPath, 'utf8'), 'mapping/control-mapping.yaml')
}

export function mappingRows(doc) {
  if (!doc || !Array.isArray(doc.mappings)) throw new Error('mapping: "mappings" array missing')
  return doc.mappings.map((row) => {
    const flat = {}
    for (const field of SCALAR_FIELDS) flat[field] = row[field]
    for (const field of LIST_FIELDS) {
      const value = row[field]
      if (!Array.isArray(value)) throw new Error(`mapping ${row.id}: "${field}" must be an inline array`)
      flat[field] = value.join('; ')
    }
    return HEADERS.map((h) => flat[h])
  })
}

export function buildCsv(doc) {
  return encodeCsv(HEADERS, mappingRows(doc))
}

function main() {
  const check = process.argv.includes('--check')
  const csvPath = join(ROOT, 'mapping', 'control-mapping.csv')
  const expected = buildCsv(loadMapping())
  if (check) {
    let actual = ''
    try {
      actual = readFileSync(csvPath, 'utf8')
    } catch {
      console.error('FAIL mapping/control-mapping.csv is missing; run node tools/build-mapping.mjs')
      process.exit(1)
    }
    if (actual !== expected) {
      console.error('FAIL mapping/control-mapping.csv is out of date; run node tools/build-mapping.mjs')
      process.exit(1)
    }
    console.log('OK mapping/control-mapping.csv matches YAML')
    return
  }
  writeFileSync(csvPath, expected, 'utf8')
  const rows = parseCsv(expected)
  console.log(`wrote ${csvPath} (${rows.length - 1} rows, ${HEADERS.length} columns)`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main()
