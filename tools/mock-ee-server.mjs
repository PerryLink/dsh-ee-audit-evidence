/**
 * Local mock of dsh-ee's audit API for tests and the synthetic example.
 *
 * It binds 127.0.0.1 only, serves SYNTHETIC records from
 * examples/synthetic-audit-records.json, and mimics the relevant behaviour of
 * dsh-ee main:
 *   - GET /api/admin/audit  (id DESC, before/limit/action/actor/via/q/since/until)
 *   - GET /healthz          ({status, version})
 *
 * By default authMode is "cookie": a valid `dsh_ee_session` cookie is required
 * and Bearer is NOT accepted, matching the web-session-only route in dsh-ee
 * main @ 8036b15. Tests can switch to "bearer", "either", "none" or "forbid".
 *
 * SYNTHETIC TEST FIXTURE ONLY. The synthetic cookie/token values in the fixture
 * are not credentials; never use this server with real data or credentials.
 */

import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
export const DEFAULT_FIXTURE_PATH = join(ROOT, 'examples', 'synthetic-audit-records.json')

export function loadSyntheticFixture(fixturePath = DEFAULT_FIXTURE_PATH) {
  const doc = JSON.parse(readFileSync(fixturePath, 'utf8'))
  if (!doc || !Array.isArray(doc.records)) throw new Error(`invalid synthetic fixture: ${fixturePath}`)
  return doc
}

function clone(value) {
  return JSON.parse(JSON.stringify(value))
}

function parseCookies(header) {
  const out = {}
  if (typeof header !== 'string') return out
  for (const part of header.split(';')) {
    const idx = part.indexOf('=')
    if (idx < 0) continue
    const name = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (name) out[name] = val
  }
  return out
}

function sendJson(res, status, body, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return
  const text = JSON.stringify(body)
  try {
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(text, 'utf8'),
      ...extraHeaders,
    })
    res.end(text)
  } catch {
    // Client may have timed out and closed the socket; that is expected in timeout tests.
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * @param {object} [options]
 * @param {object[]} [options.records]
 * @param {string} [options.version]
 * @param {'cookie'|'bearer'|'either'|'none'|'forbid'} [options.authMode]
 * @param {string} [options.cookieName]
 * @param {string} [options.expectedCookie]
 * @param {string} [options.expectedToken]
 * @param {number} [options.delayMs]
 * @param {number|null} [options.forceStatus]
 * @param {string|null} [options.forceLocation]
 * @param {boolean} [options.malformed]
 * @param {boolean} [options.empty]
 * @param {boolean} [options.healthz]
 * @param {string} [options.healthzVersion]
 * @param {boolean} [options.ignoreBefore]
 */
export async function startMockEeServer(options = {}) {
  const fixture = loadSyntheticFixture(options.fixturePath)
  const records = options.records ?? fixture.records
  const version = options.version ?? fixture.server.version
  const authMode = options.authMode ?? 'cookie'
  const cookieName = options.cookieName ?? fixture.auth.cookieName
  const expectedCookie = options.expectedCookie ?? fixture.auth.syntheticCookie
  const expectedToken = options.expectedToken ?? fixture.auth.syntheticToken
  const delayMs = options.delayMs ?? 0
  const forceStatus = options.forceStatus ?? null
  const forceLocation = options.forceLocation ?? null
  const malformed = options.malformed ?? false
  const empty = options.empty ?? false
  const healthz = options.healthz ?? true
  const healthzVersion = options.healthzVersion ?? version
  const ignoreBefore = options.ignoreBefore ?? false

  const requests = []

  const server = createServer(async (req, res) => {
    let url
    try {
      url = new URL(req.url ?? '/', 'http://127.0.0.1')
    } catch {
      sendJson(res, 400, { error: 'bad request' })
      return
    }
    requests.push({
      method: req.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams.entries()),
      authorization: req.headers.authorization ?? null,
      cookie: req.headers.cookie ?? null,
    })

    if (url.pathname === '/healthz') {
      if (!healthz) {
        sendJson(res, 404, { error: 'not found' })
        return
      }
      sendJson(res, 200, { status: 'ok', version: healthzVersion })
      return
    }

    if (url.pathname !== '/api/admin/audit') {
      sendJson(res, 404, { error: 'not found' })
      return
    }

    if (forceStatus !== null) {
      sendJson(res, forceStatus, { error: 'forced test status', code: `test.forced_${forceStatus}` }, forceLocation ? { location: forceLocation } : {})
      return
    }

    if (delayMs > 0) await sleep(delayMs)

    if (authMode === 'forbid') {
      sendJson(res, 403, { error: '没有权限执行这个操作', code: 'auth.forbidden' })
      return
    }

    const cookies = parseCookies(req.headers.cookie)
    const cookieOk = cookies[cookieName] === expectedCookie
    const bearerOk = req.headers.authorization === `Bearer ${expectedToken}`
    let authOk = true
    if (authMode === 'cookie') authOk = cookieOk
    else if (authMode === 'bearer') authOk = bearerOk
    else if (authMode === 'either') authOk = cookieOk || bearerOk
    else if (authMode === 'none') authOk = true
    if (!authOk) {
      sendJson(res, 401, { error: '请先登录', code: 'auth.login_required' })
      return
    }

    if (malformed) {
      const text = 'this is not json'
      try {
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) })
        res.end(text)
      } catch {}
      return
    }
    if (empty) {
      sendJson(res, 200, { logs: [] })
      return
    }

    let logs = clone(records)
    const qp = url.searchParams
    const before = Number.parseInt(qp.get('before') ?? '', 10)
    if (!ignoreBefore && Number.isFinite(before) && before > 0) logs = logs.filter((r) => r.id < before)
    const action = (qp.get('action') ?? '').trim()
    if (action) {
      logs = action.endsWith('.') ? logs.filter((r) => String(r.action).startsWith(action)) : logs.filter((r) => r.action === action)
    }
    const actor = Number.parseInt(qp.get('actor') ?? '', 10)
    if (Number.isFinite(actor) && actor > 0) logs = logs.filter((r) => r.actor_id === actor)
    const via = (qp.get('via') ?? '').trim()
    if (via) logs = logs.filter((r) => r.via === via)
    const q = (qp.get('q') ?? '').trim().toLowerCase()
    if (q) {
      logs = logs.filter((r) =>
        [r.actor_name, r.target, r.actor_display_name].some((v) => typeof v === 'string' && v.toLowerCase().includes(q)),
      )
    }
    for (const [key, cmp] of [
      ['since', (t, s) => t >= s],
      ['until', (t, s) => t < s],
    ]) {
      const raw = qp.get(key)
      if (raw) {
        const bound = Date.parse(raw)
        if (Number.isFinite(bound)) logs = logs.filter((r) => cmp(Date.parse(r.created_at), bound))
      }
    }
    logs.sort((a, b) => b.id - a.id)
    let limit = Number.parseInt(qp.get('limit') ?? '', 10)
    if (!Number.isFinite(limit) || limit <= 0 || limit > 200) limit = 50
    sendJson(res, 200, { logs: logs.slice(0, limit) })
  })

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const address = server.address()
  const port = typeof address === 'object' && address ? address.port : 0
  const baseUrl = `http://127.0.0.1:${port}`

  return {
    server,
    baseUrl,
    port,
    requests,
    fixture,
    cookieName,
    expectedCookie,
    expectedToken,
    async close() {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
      await new Promise((resolveClose) => server.close(() => resolveClose()))
    },
  }
}
