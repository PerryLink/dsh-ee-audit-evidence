/** RFC 4180-style CSV encode/parse (dependency-free). */

export function encodeCsv(headers, rows) {
  const esc = (value) => {
    const s = value === null || value === undefined ? '' : String(value)
    if (/[",\r\n]/.test(s) || /^\s|\s$/.test(s)) return '"' + s.replace(/"/g, '""') + '"'
    return s
  }
  const lines = [headers.map(esc).join(',')]
  for (const row of rows) lines.push(row.map(esc).join(','))
  return lines.join('\n') + '\n'
}

export function parseCsv(text) {
  const input = text.replace(/\r\n?/g, '\n')
  const rows = []
  let row = []
  let field = ''
  let inQuotes = false
  let fieldStarted = false
  let i = 0
  const n = input.length
  const finishField = () => {
    row.push(field)
    field = ''
    fieldStarted = false
  }
  const finishRow = () => {
    finishField()
    rows.push(row)
    row = []
  }
  while (i < n) {
    const ch = input[i]
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"'
          i += 2
          continue
        }
        inQuotes = false
        i++
        continue
      }
      field += ch
      i++
      continue
    }
    if (ch === '"') {
      if (fieldStarted && field !== '') throw new Error(`CSV: unexpected quote at offset ${i}`)
      inQuotes = true
      fieldStarted = true
      i++
      continue
    }
    if (ch === ',') {
      finishField()
      i++
      continue
    }
    if (ch === '\n') {
      finishRow()
      i++
      continue
    }
    field += ch
    fieldStarted = true
    i++
  }
  if (inQuotes) throw new Error('CSV: unterminated quoted field')
  if (fieldStarted || field !== '' || row.length > 0) finishRow()
  // Drop a trailing empty row caused by a final newline.
  if (rows.length > 0 && rows[rows.length - 1].length === 1 && rows[rows.length - 1][0] === '') rows.pop()
  return rows
}
