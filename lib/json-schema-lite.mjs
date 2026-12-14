/**
 * Small JSON Schema (draft 2020-12 subset) validator used by validate.mjs.
 * No dependencies; supports the keywords this MVP's schema uses so the sample
 * pack and negative fixtures are checked against the real schema file.
 */

const SUPPORTED_KEYWORDS = new Set([
  '$schema', '$id', '$defs', '$ref', 'title', 'description', 'type', 'required', 'properties',
  'additionalProperties', 'enum', 'const', 'pattern', 'format', 'minLength', 'maxLength',
  'minimum', 'maximum', 'items', 'minItems', 'maxItems', 'uniqueItems', 'oneOf', 'anyOf',
  'allOf', 'not', 'if', 'then', 'else', 'default', 'examples', 'deprecated', 'x-source',
])

function deepEqual(a, b) {
  if (a === b) return true
  if (typeof a !== typeof b || a === null || b === null) return false
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false
    return a.every((v, i) => deepEqual(v, b[i]))
  }
  if (typeof a === 'object') {
    if (Array.isArray(b)) return false
    const ak = Object.keys(a).sort()
    const bk = Object.keys(b).sort()
    if (ak.length !== bk.length || ak.some((k, i) => k !== bk[i])) return false
    return ak.every((k) => deepEqual(a[k], b[k]))
  }
  return false
}

function typeOf(value) {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number'
  return typeof value
}

function matchesType(value, type) {
  const actual = typeOf(value)
  if (type === 'number') return actual === 'number' || actual === 'integer'
  return actual === type
}

function resolveRef(root, ref) {
  if (!ref.startsWith('#/')) throw new Error(`unsupported $ref: ${ref}`)
  const parts = ref.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'))
  let cur = root
  for (const part of parts) {
    if (cur === null || typeof cur !== 'object' || !(part in cur)) throw new Error(`unresolved $ref: ${ref}`)
    cur = cur[part]
  }
  return cur
}

function checkFormat(format, value) {
  if (typeof value !== 'string') return true
  switch (format) {
    case 'date-time':
      return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value) && !Number.isNaN(Date.parse(value))
    case 'date':
      return /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value + 'T00:00:00Z'))
    case 'uri':
      try {
        const u = new URL(value)
        return Boolean(u.protocol && u.host)
      } catch {
        return false
      }
    case 'ipv4':
      return /^(\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split('.').every((o) => Number(o) <= 255 && String(Number(o)) === o)
    case 'ipv6':
      return /^[0-9a-fA-F:]+$/.test(value) && value.includes(':')
    default:
      return true
  }
}

/**
 * @param {object} schema schema node
 * @param {unknown} data instance
 * @param {{root?: object, path?: string, errors?: string[]}} [ctx]
 * @returns {string[]} error messages
 */
export function validateSchema(schema, data, ctx = {}) {
  const root = ctx.root ?? schema
  const path = ctx.path ?? '$'
  const errors = ctx.errors ?? []
  const push = (msg) => errors.push(`${path}: ${msg}`)

  if (schema === true) return errors
  if (schema === false) {
    push('schema is false (no value allowed)')
    return errors
  }
  if (schema === null || typeof schema !== 'object' || Array.isArray(schema)) {
    push('invalid schema node (must be object or boolean)')
    return errors
  }
  for (const key of Object.keys(schema)) {
    if (!SUPPORTED_KEYWORDS.has(key) && !key.startsWith('x-')) {
      push(`schema uses unsupported keyword "${key}" (extend validator or remove)`)
    }
  }

  if (schema.$ref) {
    let target
    try {
      target = resolveRef(root, schema.$ref)
    } catch (err) {
      push(err.message)
      return errors
    }
    // Draft 2020-12 allows siblings next to $ref; apply both.
    const { $ref, ...siblings } = schema
    validateSchema(target, data, { root, path, errors })
    if (Object.keys(siblings).length > 0) validateSchema(siblings, data, { root, path, errors })
    return errors
  }

  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type]
    if (!types.some((t) => matchesType(data, t))) {
      push(`expected type ${types.join('|')}, got ${typeOf(data)}`)
      return errors
    }
  }

  if (schema.const !== undefined && !deepEqual(data, schema.const)) {
    push(`must equal const ${JSON.stringify(schema.const)}`)
  }
  if (schema.enum !== undefined && !schema.enum.some((v) => deepEqual(data, v))) {
    push(`must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(', ')}`)
  }

  if (typeof data === 'string') {
    if (schema.minLength !== undefined && data.length < schema.minLength) push(`shorter than minLength ${schema.minLength}`)
    if (schema.maxLength !== undefined && data.length > schema.maxLength) push(`longer than maxLength ${schema.maxLength}`)
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(data)) push(`does not match pattern ${schema.pattern}`)
    if (schema.format !== undefined && !checkFormat(schema.format, data)) push(`does not match format ${schema.format}`)
  }
  if (typeof data === 'number') {
    if (schema.minimum !== undefined && data < schema.minimum) push(`less than minimum ${schema.minimum}`)
    if (schema.maximum !== undefined && data > schema.maximum) push(`greater than maximum ${schema.maximum}`)
  }

  if (Array.isArray(data)) {
    if (schema.minItems !== undefined && data.length < schema.minItems) push(`fewer than minItems ${schema.minItems}`)
    if (schema.maxItems !== undefined && data.length > schema.maxItems) push(`more than maxItems ${schema.maxItems}`)
    if (schema.uniqueItems) {
      for (let i = 0; i < data.length; i++) {
        for (let j = i + 1; j < data.length; j++) {
          if (deepEqual(data[i], data[j])) push(`duplicate item at indexes ${i} and ${j}`)
        }
      }
    }
    if (schema.items !== undefined) {
      data.forEach((item, i) => validateSchema(schema.items, item, { root, path: `${path}[${i}]`, errors }))
    }
  }

  if (data !== null && typeof data === 'object' && !Array.isArray(data)) {
    if (schema.required !== undefined) {
      for (const key of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(data, key)) push(`missing required property "${key}"`)
      }
    }
    const props = schema.properties ?? {}
    for (const [key, value] of Object.entries(data)) {
      if (Object.prototype.hasOwnProperty.call(props, key)) {
        validateSchema(props[key], value, { root, path: `${path}.${key}`, errors })
      } else if (schema.additionalProperties === false) {
        push(`additional property "${key}" is not allowed`)
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        validateSchema(schema.additionalProperties, value, { root, path: `${path}.${key}`, errors })
      }
    }
  }

  if (schema.allOf) for (const sub of schema.allOf) validateSchema(sub, data, { root, path, errors })
  if (schema.anyOf) {
    const ok = schema.anyOf.some((sub) => validateSchema(sub, data, { root, path, errors: [] }).length === 0)
    if (!ok) push('does not match any schema in anyOf')
  }
  if (schema.oneOf) {
    const matches = schema.oneOf.filter((sub) => validateSchema(sub, data, { root, path, errors: [] }).length === 0).length
    if (matches !== 1) push(`must match exactly one schema in oneOf (matched ${matches})`)
  }
  if (schema.not) {
    const bad = validateSchema(schema.not, data, { root, path, errors: [] }).length === 0
    if (bad) push('matches schema in "not"')
  }
  if (schema.if) {
    const cond = validateSchema(schema.if, data, { root, path, errors: [] }).length === 0
    if (cond && schema.then) validateSchema(schema.then, data, { root, path, errors })
    if (!cond && schema.else) validateSchema(schema.else, data, { root, path, errors })
  }
  return errors
}

/** Collect all `$ref` strings in a schema document. */
export function collectRefs(node, out = []) {
  if (Array.isArray(node)) {
    for (const v of node) collectRefs(v, out)
  } else if (node && typeof node === 'object') {
    if (typeof node.$ref === 'string') out.push(node.$ref)
    for (const v of Object.values(node)) collectRefs(v, out)
  }
  return out
}

/** Verify every `$ref` resolves and required keys exist in properties (schema hygiene). */
export function checkSchemaHygiene(schema) {
  const problems = []
  const refs = collectRefs(schema)
  for (const ref of refs) {
    try {
      resolveRef(schema, ref)
    } catch (err) {
      problems.push(err.message)
    }
  }
  const walk = (node, path) => {
    if (Array.isArray(node)) {
      node.forEach((v, i) => walk(v, `${path}[${i}]`))
      return
    }
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node.required)) {
      const props = node.properties
      if (!props || typeof props !== 'object') {
        if (!node.$ref && path !== '$') problems.push(`${path}: required without properties (and no $ref)`)
      } else {
        for (const key of node.required) {
          if (!(key in props)) problems.push(`${path}: required key "${key}" is not declared in properties`)
        }
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === 'examples' || k === 'default') continue
      walk(v, `${path}.${k}`)
    }
  }
  walk(schema, '$')
  return { problems, refCount: refs.length }
}
