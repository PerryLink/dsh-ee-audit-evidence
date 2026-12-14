/**
 * Evidence-pack integrity helpers: canonical JSON, SHA-256 hash chain, Ed25519 signature.
 *
 * Chain recipe (documented in docs/evidence-methodology.md):
 *   genesisHash = "0" * 64
 *   prevHash_0  = genesisHash
 *   hash_i      = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )
 *   prevHash_i+1 = hash_i
 *   headHash    = hash_last
 *
 * Pack signature recipe:
 *   value = base64( Ed25519( canonicalJson( pack with integrity.signature.value removed ) ) )
 *   The public key is embedded in integrity.signature.publicKeyPem so a recipient can
 *   verify offline; production must pin the key via an out-of-band trusted channel.
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const GENESIS_HASH = '0'.repeat(64)

function canonicalValue(value, seen) {
  if (value === null) return 'null'
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonical JSON: non-finite number')
    if (Object.is(value, -0)) return '0'
    return JSON.stringify(value)
  }
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    if (seen.has(value)) throw new Error('canonical JSON: circular array')
    seen.add(value)
    const out = '[' + value.map((v) => canonicalValue(v, seen)).join(',') + ']'
    seen.delete(value)
    return out
  }
  if (typeof value === 'object') {
    if (seen.has(value)) throw new Error('canonical JSON: circular object')
    seen.add(value)
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort()
    const out = '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalValue(value[k], seen)).join(',') + '}'
    seen.delete(value)
    return out
  }
  throw new Error(`canonical JSON: unsupported type ${typeof value}`)
}

/** RFC 8785-style canonical JSON for the value types used by the evidence pack. */
export function canonicalJson(value) {
  return canonicalValue(value, new Set())
}

export function sha256Hex(data) {
  return createHash('sha256').update(typeof data === 'string' ? Buffer.from(data, 'utf8') : data).digest('hex')
}

export function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function clone(value) {
  return JSON.parse(JSON.stringify(value))
}

/** Compute the hash of one event given the previous chain hash. */
export function computeEventHash(event, prevHash) {
  const copy = clone(event)
  if (copy.integrity && typeof copy.integrity === 'object') delete copy.integrity.hash
  return sha256Hex(prevHash + '\n' + canonicalJson(copy))
}

/** Apply a hash chain to `events` in place (assigns integrity.seq/prevHash/hash). Returns chain descriptor. */
export function chainEvents(events, { chainId, genesisHash = GENESIS_HASH }) {
  let prev = genesisHash
  events.forEach((event, index) => {
    if (!event.integrity || typeof event.integrity !== 'object') event.integrity = {}
    event.integrity.seq = index
    event.integrity.prevHash = prev
    const hash = computeEventHash(event, prev)
    event.integrity.hash = hash
    prev = hash
  })
  return {
    chainId,
    hashAlgorithm: 'SHA-256',
    canonicalization: 'RFC 8785-style canonical JSON (sorted keys, UTF-8, no insignificant whitespace)',
    genesisHash,
    headHash: prev,
    eventCount: events.length,
    hashRecipe: "sha256(prevHash + '\\n' + canonicalJson(event without integrity.hash))",
  }
}

/** Verify the event chain. Returns a list of problems (empty = valid). */
export function verifyEventChain(events, chain) {
  const problems = []
  if (!Array.isArray(events) || events.length === 0) return ['events is empty or not an array']
  if (!chain || typeof chain !== 'object') return ['chain descriptor missing']
  if (chain.genesisHash !== GENESIS_HASH) problems.push(`chain.genesisHash must be ${GENESIS_HASH}`)
  let prev = chain.genesisHash
  events.forEach((event, index) => {
    const integ = event.integrity
    if (!integ || typeof integ !== 'object') {
      problems.push(`events[${index}]: missing integrity`)
      return
    }
    if (integ.seq !== index) problems.push(`events[${index}]: integrity.seq ${integ.seq} != ${index}`)
    if (integ.prevHash !== prev) problems.push(`events[${index}]: integrity.prevHash mismatch`)
    const expected = computeEventHash(event, prev)
    if (integ.hash !== expected) problems.push(`events[${index}]: integrity.hash mismatch (expected ${expected})`)
    prev = integ.hash
  })
  if (chain.eventCount !== events.length) problems.push(`chain.eventCount ${chain.eventCount} != ${events.length}`)
  if (chain.headHash !== prev) problems.push(`chain.headHash mismatch (expected ${prev})`)
  if (chain.hashAlgorithm !== 'SHA-256') problems.push(`chain.hashAlgorithm must be SHA-256`)
  return problems
}

function signingBytes(pack) {
  const copy = clone(pack)
  if (copy.integrity && copy.integrity.signature) delete copy.integrity.signature.value
  return Buffer.from(canonicalJson(copy), 'utf8')
}

export function generateSigningKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

/** Attach an Ed25519 signature over the canonical pack (minus signature.value). */
export function signPack(pack, privateKeyPem, { keyId, signedAt }) {
  const copy = clone(pack)
  if (!copy.integrity) copy.integrity = {}
  const pub = createPublicKey(createPrivateKey(privateKeyPem)).export({ type: 'spki', format: 'pem' }).toString()
  copy.integrity.signature = {
    alg: 'Ed25519',
    keyId,
    publicKeyPem: pub,
    signedAt,
    payload: 'canonicalJson(pack without integrity.signature.value)',
    value: '',
  }
  const sig = cryptoSign(null, signingBytes(copy), createPrivateKey(privateKeyPem))
  copy.integrity.signature.value = sig.toString('base64')
  return copy
}

/** Verify the pack's Ed25519 signature using the embedded public key. */
export function verifyPackSignature(pack) {
  const sig = pack?.integrity?.signature
  if (!sig || typeof sig !== 'object') return ['integrity.signature missing']
  if (sig.alg !== 'Ed25519') return [`unsupported signature alg: ${sig.alg}`]
  if (typeof sig.value !== 'string' || sig.value.length === 0) return ['signature.value missing']
  if (typeof sig.publicKeyPem !== 'string' || !sig.publicKeyPem.includes('BEGIN PUBLIC KEY')) return ['signature.publicKeyPem missing']
  try {
    const ok = cryptoVerify(null, signingBytes(pack), createPublicKey(sig.publicKeyPem), Buffer.from(sig.value, 'base64'))
    return ok ? [] : ['Ed25519 signature verification failed']
  } catch (err) {
    return [`signature verification error: ${err.message}`]
  }
}
