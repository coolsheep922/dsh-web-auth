/**
 * Password hashing and signed browser sessions for dsh-web-auth.
 * Node built-ins only: scrypt for passwords, HMAC-SHA256 for session cookies.
 */

import { createHash, createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'

const scrypt = promisify(scryptCallback)

const SCRYPT_N = 16_384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_MAXMEM = 64 * 1024 * 1024
const KEY_BYTES = 32
const SESSION_VERSION = 'v1'
const SESSION_PREFIX = 'v1.'

/** `scrypt$<N>$<r>$<p>$<salt base64url>$<hash base64url>` */
const PASSWORD_FORMAT = /^scrypt\$(\d{1,7})\$(\d{1,2})\$(\d{1,2})\$([A-Za-z0-9_-]{16,128})\$([A-Za-z0-9_-]{16,128})$/

/**
 * Parse an encoded password hash.
 * @param {unknown} value
 * @returns {{ N: number, r: number, p: number, salt: Buffer, hash: Buffer } | undefined}
 */
export function parsePasswordHash(value) {
  if (typeof value !== 'string') return undefined
  const match = PASSWORD_FORMAT.exec(value)
  if (match === null) return undefined
  const [, encodedN, encodedR, encodedP, encodedSalt, encodedHash] = match
  const N = Number(encodedN)
  const r = Number(encodedR)
  const p = Number(encodedP)
  // Bound the cost so a malformed or hand-edited value cannot hang request handling.
  if (!(N >= 1024 && N <= 1_048_576 && (N & (N - 1)) === 0)) return undefined
  if (!(r >= 1 && r <= 16) || !(p >= 1 && p <= 16)) return undefined
  if (N * r * 128 > SCRYPT_MAXMEM) return undefined
  const salt = Buffer.from(encodedSalt, 'base64url')
  const hash = Buffer.from(encodedHash, 'base64url')
  if (salt.length < 8 || salt.length > 64) return undefined
  if (hash.length < 16 || hash.length > 64) return undefined
  return { N, r, p, salt, hash }
}

/**
 * Whether a value is a well-formed encoded password hash.
 * @param {unknown} value
 * @returns {boolean}
 */
export function isPasswordHash(value) {
  return parsePasswordHash(value) !== undefined
}

/**
 * Compare two strings without leaking their content or length through timing.
 * @param {unknown} left
 * @param {unknown} right
 * @returns {boolean}
 */
export function equalStrings(left, right) {
  const actual = createHash('sha256').update(String(left)).digest()
  const expected = createHash('sha256').update(String(right)).digest()
  return timingSafeEqual(actual, expected)
}

/**
 * Hash a password with a fresh salt.
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function hashPassword(password) {
  const salt = randomBytes(16)
  const derived = await scrypt(String(password), salt, KEY_BYTES, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${Buffer.from(derived).toString('base64url')}`
}

/**
 * Verify a password against an encoded hash in constant time.
 * @param {string} password
 * @param {string} encoded
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(password, encoded) {
  const parsed = parsePasswordHash(encoded)
  if (parsed === undefined) return false
  const derived = await scrypt(String(password), parsed.salt, parsed.hash.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem: SCRYPT_MAXMEM,
  })
  const actual = Buffer.from(derived)
  return actual.length === parsed.hash.length && timingSafeEqual(actual, parsed.hash)
}

/**
 * Derive the cookie-signing key from the password hash and the install's
 * random secret. Both are required: a leaked configuration alone cannot forge a
 * session, and changing the password still invalidates every existing session.
 * @param {string} passwordHash
 * @param {Buffer} secret - the 32 bytes stored beside the profile.
 * @returns {Buffer}
 */
export function deriveSessionSecret(passwordHash, secret) {
  return createHmac('sha256', secret).update(`dsh-web-auth/session/v2\n${passwordHash}`).digest()
}

/**
 * A fresh per-install secret to persist below `$DSH_HOME`.
 * @returns {Buffer}
 */
export function createSessionSecret() {
  return randomBytes(32)
}

/**
 * Create a signed session value bound to one user and one authority.
 * @param {Buffer} secret
 * @param {{ user: string, host: string, expiresAt: number }} input
 * @returns {string}
 */
export function createSessionValue(secret, { user, host, expiresAt }) {
  const payload = { v: 1, u: user, h: String(host).toLowerCase(), exp: expiresAt }
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
  const mac = createHmac('sha256', secret).update(SESSION_PREFIX + body).digest('base64url')
  return SESSION_PREFIX + body + '.' + mac
}

/**
 * Verify a signed session value.
 * @param {string} value
 * @param {Buffer} secret
 * @param {{ user: string, host: string, now: number, maxAgeMs: number }} input
 * @returns {boolean}
 */
export function readSessionValue(value, secret, { user, host, now, maxAgeMs }) {
  if (typeof value !== 'string' || typeof secret !== 'object' || secret === null) return false
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0] !== 'v1') return false
  const [, body, mac] = parts
  const expected = createHmac('sha256', secret).update(SESSION_PREFIX + body).digest()
  const actual = Buffer.from(mac, 'base64url')
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return false
  let payload
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'))
  } catch {
    return false
  }
  if (payload === null || typeof payload !== 'object') return false
  if (payload.v !== 1 || payload.u !== user) return false
  if (payload.h !== String(host).toLowerCase()) return false
  const expiresAt = payload.exp
  if (!Number.isSafeInteger(expiresAt)) return false
  if (expiresAt <= now) return false
  if (expiresAt - now > maxAgeMs) return false
  return true
}

/**
 * Read one cookie by name from a Cookie header.
 * @param {string} header
 * @param {string} name
 * @returns {string | undefined}
 */
export function parseCookie(header, name) {
  if (typeof header !== 'string') return undefined
  for (const segment of header.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1) continue
    if (segment.slice(0, at).trim() !== name) continue
    return segment.slice(at + 1).trim()
  }
  return undefined
}

/**
 * Serialize the session cookie.
 * @param {string} name
 * @param {string} value
 * @param {{ maxAgeSeconds: number, expiresAt: number, secure: boolean }} input
 * @returns {string}
 */
export function formatSessionCookie(name, value, { maxAgeSeconds, expiresAt, secure }) {
  const base = `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}; Expires=${new Date(expiresAt).toUTCString()}`
  return secure ? `${base}; Secure` : base
}

/**
 * Serialize a cookie that clears the session.
 * @param {string} name
 * @param {boolean} secure
 * @returns {string}
 */
export function clearSessionCookie(name, secure) {
  const base = `${name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`
  return secure ? `${base}; Secure` : base
}

/**
 * Read a header from either a Fetch `Headers` or a node-style header object.
 * @param {{ headers?: unknown }} request
 * @param {string} name
 * @returns {string | undefined}
 */
export function headerOf(request, name) {
  const headers = request?.headers
  if (headers === undefined || headers === null) return undefined
  if (typeof headers.get === 'function') {
    const value = headers.get(name)
    return typeof value === 'string' ? value : undefined
  }
  const value = headers[name]
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return value.join('; ')
  return undefined
}
