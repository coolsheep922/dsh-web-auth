import test from 'node:test'
import assert from 'node:assert/strict'

import {
  clearSessionCookie,
  createSessionValue,
  deriveSessionSecret,
  formatSessionCookie,
  hashPassword,
  headerOf,
  isPasswordHash,
  parseCookie,
  readSessionValue,
  verifyPassword,
} from '../src/session.js'

const HASH = await hashPassword('correct horse battery staple')
const SECRET = deriveSessionSecret(HASH, Buffer.alloc(32, 7))
const HOST = 'example.test:20443'
const NOW = 1_800_000_000_000
const MAX_AGE = 7 * 24 * 60 * 60 * 1000

test('password hashes round-trip and reject a wrong password', async () => {
  assert.equal(isPasswordHash(HASH), true)
  assert.equal(await verifyPassword('correct horse battery staple', HASH), true)
  assert.equal(await verifyPassword('wrong', HASH), false)
})

test('malformed hashes are refused', async () => {
  for (const value of ['', 'plain', 'scrypt$1$2$3', 'scrypt$1000$8$1$aaaa$bbbb', 'scrypt$16384$8$1$%%%$bbbb']) {
    assert.equal(isPasswordHash(value), false, value)
    assert.equal(await verifyPassword('x', value), false, value)
  }
})

test('session values verify only for the same user, authority and window', () => {
  const value = createSessionValue(SECRET, { user: 'admin', host: HOST, expiresAt: NOW + MAX_AGE })
  const read = options => readSessionValue(value, SECRET, {
    user: 'admin', host: HOST, now: NOW, maxAgeMs: MAX_AGE, ...options,
  })
  assert.equal(read({}), true)
  assert.equal(read({ user: 'other' }), false)
  assert.equal(read({ host: 'evil.example' }), false)
  assert.equal(read({ now: NOW + MAX_AGE + 1 }), false)
  assert.equal(read({ maxAgeMs: MAX_AGE - 1 }), false)
})

test('tampered session values are refused', () => {
  const value = createSessionValue(SECRET, { user: 'admin', host: HOST, expiresAt: NOW + MAX_AGE })
  const [version, body, mac] = value.split('.')
  const forged = `${version}.${Buffer.from(JSON.stringify({ v: 1, u: 'admin', h: HOST, exp: NOW + 10 * MAX_AGE })).toString('base64url')}.${mac}`
  assert.equal(readSessionValue(forged, SECRET, { user: 'admin', host: HOST, now: NOW, maxAgeMs: MAX_AGE }), false)
  assert.equal(readSessionValue(`${version}.${body}.${'A'.repeat(mac.length)}`, SECRET, {
    user: 'admin', host: HOST, now: NOW, maxAgeMs: MAX_AGE,
  }), false)
  assert.equal(readSessionValue('garbage', SECRET, { user: 'admin', host: HOST, now: NOW, maxAgeMs: MAX_AGE }), false)
})

test('cookies parse and serialize', () => {
  assert.equal(parseCookie('a=1; dsh_web_auth=xyz; b=2', 'dsh_web_auth'), 'xyz')
  assert.equal(parseCookie('a=1', 'dsh_web_auth'), undefined)
  const cookie = formatSessionCookie('dsh_web_auth', 'xyz', {
    maxAgeSeconds: 604800, expiresAt: NOW, secure: true,
  })
  assert.match(cookie, /^dsh_web_auth=xyz; Path=\/; HttpOnly; SameSite=Strict; Max-Age=604800; Expires=/)
  assert.match(cookie, /; Secure$/)
  assert.match(clearSessionCookie('dsh_web_auth', false), /Max-Age=0/)
  assert.doesNotMatch(clearSessionCookie('dsh_web_auth', false), /Secure/)
})

test('headers are read from Fetch Headers and node objects alike', () => {
  assert.equal(headerOf({ headers: new Headers({ host: HOST }) }, 'host'), HOST)
  assert.equal(headerOf({ headers: { host: HOST } }, 'host'), HOST)
  assert.equal(headerOf({ headers: { cookie: ['a=1', 'b=2'] } }, 'cookie'), 'a=1; b=2')
  assert.equal(headerOf({}, 'host'), undefined)
})
