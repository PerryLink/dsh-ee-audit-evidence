/**
 * Minimal, dependency-free YAML parser for the restricted subset used by this MVP.
 *
 * Supported:
 *   - mappings (`key: value`, nested by indentation)
 *   - sequences (`- scalar`, `- key: value` map items, nested by indentation)
 *   - inline arrays (`[a, "b", c]`)
 *   - double-quoted strings (JSON escapes), plain scalars, integers, booleans, null
 *   - `#` comments outside quotes, blank lines, `---` document marker
 *
 * Not supported (on purpose, keep files auditable): anchors/aliases, block scalars
 * (`|`, `>`), multi-document streams, flow mappings (`{a: b}`), tags, multi-line
 * plain scalars. Any unsupported construct fails loudly with a line number.
 */

export class YamlError extends Error {
  constructor(message, line) {
    super(line ? `line ${line}: ${message}` : message)
    this.name = 'YamlError'
    this.line = line
  }
}

function stripComment(raw) {
  let out = ''
  let inQuote = false
  let escaped = false
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]
    if (inQuote) {
      out += ch
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === '"') inQuote = false
      continue
    }
    if (ch === '"') {
      inQuote = true
      out += ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) break
    out += ch
  }
  return out
}

function parseScalarToken(raw, line) {
  const text = raw.trim()
  if (text === '') return null
  if (text.startsWith('"')) {
    let end = -1
    let escaped = false
    for (let i = 1; i < text.length; i++) {
      const ch = text[i]
      if (escaped) {
        escaped = false
        continue
      }
      if (ch === '\\') {
        escaped = true
        continue
      }
      if (ch === '"') {
        end = i
        break
      }
    }
    if (end !== -1) {
      const tail = text.slice(end + 1).trim()
      if (tail !== '') throw new YamlError(`unexpected text after quoted scalar: ${tail}`, line)
      try {
        return JSON.parse(text.slice(0, end + 1))
      } catch (err) {
        throw new YamlError(`invalid double-quoted string: ${err.message}`, line)
      }
    }
  }
  if (text.startsWith('[')) {
    if (!text.endsWith(']')) throw new YamlError('inline array must be closed on the same line', line)
    return parseInlineArray(text.slice(1, -1), line)
  }
  if (text.startsWith('{')) throw new YamlError('flow mappings are not supported; use block style', line)
  if (text.startsWith('|') || text.startsWith('>')) {
    throw new YamlError('block scalars are not supported; use a double-quoted single-line string', line)
  }
  if (text === 'true') return true
  if (text === 'false') return false
  if (text === 'null' || text === '~') return null
  if (/^-?(0|[1-9]\d*)(\.\d+)?$/.test(text)) return Number(text)
  if (/^[&*!]/.test(text)) throw new YamlError('anchors/aliases/tags are not supported', line)
  return text
}

function parseInlineArray(body, line) {
  const items = []
  let i = 0
  const n = body.length
  const skipWs = () => {
    while (i < n && /\s/.test(body[i])) i++
  }
  skipWs()
  if (i >= n) return items
  while (i < n) {
    skipWs()
    if (i >= n) break
    if (body[i] === ',') throw new YamlError('empty item in inline array', line)
    if (body[i] === '"') {
      let j = i + 1
      let escaped = false
      for (; j < n; j++) {
        const ch = body[j]
        if (escaped) {
          escaped = false
          continue
        }
        if (ch === '\\') {
          escaped = true
          continue
        }
        if (ch === '"') break
      }
      if (j >= n) throw new YamlError('unterminated string in inline array', line)
      const token = body.slice(i, j + 1)
      try {
        items.push(JSON.parse(token))
      } catch (err) {
        throw new YamlError(`invalid string in inline array: ${err.message}`, line)
      }
      i = j + 1
    } else {
      let j = i
      while (j < n && body[j] !== ',') j++
      const token = body.slice(i, j).trim()
      if (token === '') throw new YamlError('empty item in inline array', line)
      if (token.startsWith('[') || token.startsWith('{')) {
        throw new YamlError('nested inline collections are not supported', line)
      }
      items.push(parseScalarToken(token, line))
      i = j
    }
    skipWs()
    if (i < n) {
      if (body[i] !== ',') throw new YamlError('expected "," between inline array items', line)
      i++
      skipWs()
      if (i >= n) throw new YamlError('trailing comma in inline array', line)
    }
  }
  return items
}

const KEY_RE = /^([A-Za-z_][A-Za-z0-9_.-]*):(?:\s+(.*)|\s*)$/

function splitKey(text) {
  const m = KEY_RE.exec(text)
  if (!m) return null
  return { key: m[1], rest: m[2] ?? '' }
}

class Parser {
  constructor(source) {
    this.lines = []
    const rawLines = source.replace(/\r\n?/g, '\n').split('\n')
    for (let idx = 0; idx < rawLines.length; idx++) {
      const lineNo = idx + 1
      let raw = rawLines[idx]
      if (/^\t/.test(raw)) throw new YamlError('tabs are not allowed for indentation', lineNo)
      const cleaned = stripComment(raw).replace(/\s+$/, '')
      if (cleaned.trim() === '') continue
      const trimmed = cleaned.trim()
      if (trimmed === '---' || trimmed === '...') continue
      const indent = cleaned.length - cleaned.trimStart().length
      const content = cleaned.slice(indent)
      if (content === '-' || content.startsWith('- ')) {
        this.lines.push({ lineNo, indent, dash: true, content })
      } else {
        this.lines.push({ lineNo, indent, dash: false, content })
      }
    }
    this.pos = 0
  }

  peek() {
    return this.lines[this.pos]
  }

  parseDocument() {
    if (this.lines.length === 0) return null
    const first = this.lines[0]
    if (first.indent !== 0) throw new YamlError('top-level block must start at column 0', first.lineNo)
    const value = this.parseBlock(0)
    if (this.pos < this.lines.length) {
      const extra = this.lines[this.pos]
      throw new YamlError(`unexpected content (indent ${extra.indent})`, extra.lineNo)
    }
    return value
  }

  parseBlock(indent) {
    const first = this.peek()
    if (!first) throw new YamlError('unexpected end of document')
    if (first.indent !== indent) throw new YamlError(`expected indent ${indent}, got ${first.indent}`, first.lineNo)
    return first.dash ? this.parseSequence(indent) : this.parseMapping(indent)
  }

  parseMapping(indent) {
    const obj = {}
    while (this.pos < this.lines.length) {
      const line = this.peek()
      if (line.indent < indent) break
      if (line.indent > indent) throw new YamlError(`unexpected indentation (expected ${indent})`, line.lineNo)
      if (line.dash) break
      this.pos++
      const kv = splitKey(line.content)
      if (!kv) throw new YamlError(`expected "key: value", got: ${line.content}`, line.lineNo)
      if (Object.prototype.hasOwnProperty.call(obj, kv.key)) {
        throw new YamlError(`duplicate key "${kv.key}"`, line.lineNo)
      }
      if (kv.rest.trim() !== '') {
        obj[kv.key] = parseScalarToken(kv.rest, line.lineNo)
      } else {
        const next = this.peek()
        if (next && next.indent > indent) {
          obj[kv.key] = this.parseBlock(next.indent)
        } else {
          obj[kv.key] = null
        }
      }
    }
    return obj
  }

  parseSequence(indent) {
    const arr = []
    while (this.pos < this.lines.length) {
      const line = this.peek()
      if (line.indent < indent) break
      if (line.indent > indent || !line.dash) {
        if (line.indent === indent && !line.dash) break
        throw new YamlError(`unexpected line in sequence (expected "- " at indent ${indent})`, line.lineNo)
      }
      this.pos++
      const afterDash = line.content === '-' ? '' : line.content.slice(2)
      if (afterDash.trim() === '') {
        const next = this.peek()
        if (!next || next.indent <= indent) {
          arr.push(null)
        } else {
          arr.push(this.parseBlock(next.indent))
        }
        continue
      }
      const kv = splitKey(afterDash)
      if (kv) {
        // Sequence item that starts a mapping: continuation keys sit at indent + 2.
        const itemIndent = indent + 2
        const map = {}
        const setFirst = (key, rest, lineNo) => {
          if (Object.prototype.hasOwnProperty.call(map, key)) {
            throw new YamlError(`duplicate key "${key}"`, lineNo)
          }
          if (rest.trim() !== '') {
            map[key] = parseScalarToken(rest, lineNo)
          } else {
            const next = this.peek()
            if (next && next.indent > itemIndent) {
              map[key] = this.parseBlock(next.indent)
            } else {
              map[key] = null
            }
          }
        }
        setFirst(kv.key, kv.rest, line.lineNo)
        while (this.pos < this.lines.length) {
          const cont = this.peek()
          if (cont.indent !== itemIndent || cont.dash) break
          if (cont.indent > itemIndent) {
            throw new YamlError(`unexpected indentation inside list item (expected ${itemIndent})`, cont.lineNo)
          }
          this.pos++
          const ckv = splitKey(cont.content)
          if (!ckv) throw new YamlError(`expected "key: value", got: ${cont.content}`, cont.lineNo)
          setFirst(ckv.key, ckv.rest, cont.lineNo)
        }
        arr.push(map)
      } else {
        arr.push(parseScalarToken(afterDash, line.lineNo))
      }
    }
    return arr
  }
}

export function parseYaml(source) {
  return new Parser(source).parseDocument()
}

export function parseYamlFile(text, label = 'yaml') {
  try {
    return parseYaml(text)
  } catch (err) {
    if (err instanceof YamlError) {
      const wrapped = new YamlError(`${label}: ${err.message}`, err.line)
      throw wrapped
    }
    throw err
  }
}
