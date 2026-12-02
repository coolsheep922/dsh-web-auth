import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { apply } from '../index.js'
import { hashPassword } from '../src/session.js'

const HOST = 'example.test:20443'
const PASSWORD = 's3cret-pass'

const silent = { info() {}, warn() {}, error() {} }

/** Each case gets its own $DSH_HOME so the install secret never crosses over. */
function isolateHome() {
  const home = mkdtempSync(join(tmpdir(), 'dsh-web-auth-test-'))
  process.env.DSH_HOME = home
  return home
}

async function setup(overrides = {}, home = isolateHome()) {
  process.env.DSH_HOME = home
  const passwordHash = await hashPassword(PASSWORD)
  const routes = new Map()
  const effects = []
  const webServer = {
    protocol: 'https:',
    register(route) {
      routes.set(route.path, route)
      return () => { routes.delete(route.path) }
    },
  }
  const original = {
    isAuthenticated: () => false,
    authenticateApi: () => undefined,
    authorizeIndex: () => false,
    authorizeConnect() {},
    authenticatedUrl: baseUrl => `${baseUrl}?token=old`,
  }
  const connection = { browserAuth: original }
  const ctx = {
    logger: silent,
    effect(callback) { effects.push(callback()) },
  }
  ctx.connection = connection
  ctx.webServer = webServer
  apply(ctx, { username: 'admin', passwordHash, ...overrides })
  return { connection, original, routes, effects, passwordHash, home }
}

function dispose(effects) {
  for (const effect of [...effects].reverse()) {
    if (typeof effect === 'function') effect()
  }
}

function response() {
  const out = { status: 0, headers: {}, body: undefined }
  return {
    out,
    headersSent: false,
    writeHead(status, headers) {
      out.status = status
      out.headers = headers ?? {}
      this.headersSent = true
    },
    end(body) {
      out.body = body
      this.headersSent = true
    },
  }
}

function nodeRequest({ method = 'GET', url = '/', headers = {}, body = '', ip = '203.0.113.9' } = {}) {
  return {
    method,
    url,
    headers: { host: HOST, ...headers },
    socket: { remoteAddress: ip },
    async *[Symbol.asyncIterator]() {
      if (body !== '') yield Buffer.from(body)
    },
  }
}

function fetchRequest(url, headers = {}) {
  return { url, headers: new Headers({ host: HOST, ...headers }) }
}

function sessionCookie(out) {
  const raw = out.headers['set-cookie']
  assert.equal(typeof raw, 'string')
  const first = raw.split(';')[0]
  assert.match(first, /^dsh_web_auth=/)
  return first
}

test('installs the routes and replaces connection.browserAuth', async () => {
  const { connection, original, routes, effects } = await setup()
  assert.equal(typeof connection.browserAuth.isAuthenticated, 'function')
  assert.notEqual(connection.browserAuth, original)
  assert.equal(routes.has('/login'), true)
  assert.equal(routes.has('/logout'), true)
  assert.equal(connection.browserAuth.authenticatedUrl('https://x/'), 'https://x/')
  dispose(effects)
  assert.equal(connection.browserAuth, original)
  assert.equal(routes.size, 0)
})

test('an unauthenticated index request redirects to /login without leaking the token', async () => {
  const { connection, effects } = await setup()
  const res = response()
  const admitted = connection.browserAuth.authorizeIndex(
    fetchRequest('https://example.test:20443/reports?token=leak'),
    res,
  )
  assert.equal(admitted, false)
  assert.equal(res.out.status, 303)
  assert.equal(res.out.headers.location, './login?next=%2Freports')
  dispose(effects)
})

test('the login page is served without a session', async () => {
  const { routes, effects } = await setup()
  const res = response()
  await routes.get('/login').handler(nodeRequest({ url: '/login' }), res)
  assert.equal(res.out.status, 200)
  assert.match(res.out.headers['content-type'], /text\/html/)
  assert.match(String(res.out.body), /name="username"/)
  assert.match(String(res.out.body), /novalidate/)
  assert.match(String(res.out.body), /action="login"/)
  assert.match(String(res.out.headers['content-security-policy']), /default-src 'none'/)
  dispose(effects)
})

test('the login form keeps the path from the query string', async () => {
  const { routes, effects } = await setup()

  const requested = response()
  await routes.get('/login').handler(nodeRequest({ url: '/login?next=%2Freports%3Fx%3D1' }), requested)
  assert.equal(requested.out.status, 200)
  assert.match(String(requested.out.body), /name="next" value="\/reports\?x=1"/)

  const plain = response()
  await routes.get('/login').handler(nodeRequest({ url: '/login' }), plain)
  assert.doesNotMatch(String(plain.out.body), /name="next"/)

  // A hostile next never reaches the form, not even as a hidden field.
  const hostile = response()
  await routes.get('/login').handler(nodeRequest({ url: '/login?next=%2F..%2F%2Fevil.example' }), hostile)
  assert.doesNotMatch(String(hostile.out.body), /name="next"/)
  dispose(effects)
})

test('the page follows the locale and the configured theme', async () => {
  const { routes, effects } = await setup({ theme: 'dark' })
  const res = response()
  await routes.get('/login').handler(nodeRequest({
    url: '/login',
    headers: { 'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8' },
  }), res)
  const body = String(res.out.body)
  assert.match(body, /<html lang="zh-CN" data-theme="dark">/)
  assert.match(body, /class="wordmark"/)
  assert.match(body, /用户名/)
  assert.doesNotMatch(body, /登录以继续/)
  assert.doesNotMatch(body, /受本地密码保护/)
  dispose(effects)
})

test('a correct password sets a session cookie that admits the request', async () => {
  const { connection, routes, effects } = await setup()
  const res = response()
  const form = new URLSearchParams({ username: 'admin', password: PASSWORD, next: '/reports' })
  await routes.get('/login').handler(nodeRequest({
    method: 'POST',
    url: '/login',
    body: form.toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  }), res)

  assert.equal(res.out.status, 303)
  assert.equal(res.out.headers.location, './reports')
  assert.match(res.out.headers['set-cookie'], /HttpOnly/)
  assert.match(res.out.headers['set-cookie'], /SameSite=Strict/)
  assert.match(res.out.headers['set-cookie'], /; Secure/)

  const cookie = sessionCookie(res.out)
  assert.equal(connection.browserAuth.isAuthenticated({ headers: { host: HOST, cookie } }), true)
  assert.equal(connection.browserAuth.isAuthenticated({ headers: { host: 'evil.example', cookie } }), false)
  assert.equal(connection.browserAuth.isAuthenticated({ headers: { host: HOST, cookie: 'dsh_web_auth=bad' } }), false)

  const index = response()
  assert.equal(connection.browserAuth.authorizeIndex(fetchRequest('/', { cookie }), index), true)
  assert.equal(index.out.status, 0)
  dispose(effects)
})

test('open redirects and login loops are refused', async () => {
  const { routes, effects } = await setup()
  for (const next of [
    '//evil.example/',
    'https://evil.example/',
    '/login',
    '/login?next=/x',
    // These look local before URL normalization, which turns them into
    // protocol-relative URLs a browser would resolve off-site.
    '/..//evil.example',
    '/.//evil.example',
    '/..///evil.example',
  ]) {
    const res = response()
    const form = new URLSearchParams({ username: 'admin', password: PASSWORD, next })
    await routes.get('/login').handler(nodeRequest({ method: 'POST', url: '/login', body: form.toString() }), res)
    assert.equal(res.out.status, 303, next)
    assert.equal(res.out.headers.location, './', next)
  }
  dispose(effects)
})

test('empty fields use the styled error box instead of a native bubble', async () => {
  const { routes, effects } = await setup()
  const post = async body => {
    const res = response()
    await routes.get('/login').handler(nodeRequest({
      method: 'POST',
      url: '/login',
      body: new URLSearchParams(body).toString(),
      headers: { 'accept-language': 'zh-CN,zh;q=0.9' },
    }), res)
    return res
  }

  const noUsername = await post({ username: '', password: 'secret' })
  assert.equal(noUsername.out.status, 400)
  assert.match(String(noUsername.out.body), /id="username-error"/)
  assert.match(String(noUsername.out.body), /aria-invalid="true"/)
  assert.doesNotMatch(String(noUsername.out.body), /class="error"/)

  const noPassword = await post({ username: 'admin', password: '' })
  assert.equal(noPassword.out.status, 400)
  assert.match(String(noPassword.out.body), /id="password-error"/)
  assert.match(String(noPassword.out.body), /请输入密码/)
  assert.equal(noPassword.out.headers['set-cookie'], undefined)
  dispose(effects)
})

test('a wrong password is refused and repeated failures lock the client', async () => {
  const { routes, effects } = await setup({ maxFailures: 2, lockMinutes: 1 })
  const attempt = async (password) => {
    const res = response()
    await routes.get('/login').handler(nodeRequest({
      method: 'POST',
      url: '/login',
      body: new URLSearchParams({ username: 'admin', password }).toString(),
    }), res)
    return res
  }

  const wrong = await attempt('nope')
  assert.equal(wrong.out.status, 401)
  assert.equal(wrong.out.headers['set-cookie'], undefined)
  assert.match(String(wrong.out.body), /Incorrect username or password/)

  await attempt('nope')
  const locked = await attempt(PASSWORD)
  assert.equal(locked.out.status, 429)
  assert.equal(typeof locked.out.headers['retry-after'], 'string')
  assert.ok(Number(locked.out.headers['retry-after']) >= 1)
  dispose(effects)
})

test('an unknown username is refused exactly like a wrong password', async () => {
  const { routes, effects } = await setup()
  const res = response()
  await routes.get('/login').handler(nodeRequest({
    method: 'POST',
    url: '/login',
    body: new URLSearchParams({ username: 'root', password: PASSWORD }).toString(),
  }), res)
  assert.equal(res.out.status, 401)
  assert.equal(res.out.headers['set-cookie'], undefined)
  assert.match(String(res.out.body), /Incorrect username or password/)
  dispose(effects)
})

test('a listener without TLS warns that the cookie cannot be Secure', async () => {
  const warnings = []
  isolateHome()
  const passwordHash = await hashPassword(PASSWORD)
  const connection = {
    browserAuth: {
      isAuthenticated: () => false,
      authenticateApi: () => undefined,
      authorizeIndex: () => false,
      authorizeConnect() {},
      authenticatedUrl: base => base,
    },
  }
  const ctx = {
    logger: { info() {}, warn: message => warnings.push(String(message)), error() {} },
    effect(callback) { callback() },
    connection,
    webServer: { protocol: 'http:', register() { return () => {} } },
  }
  apply(ctx, { username: 'admin', passwordHash })
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /does not serve TLS/)
})

test('logout clears a session but ignores a cross-site request without one', async () => {
  const { routes, effects } = await setup()

  const login = response()
  await routes.get('/login').handler(nodeRequest({
    method: 'POST',
    url: '/login',
    body: new URLSearchParams({ username: 'admin', password: PASSWORD }).toString(),
  }), login)
  const cookie = sessionCookie(login.out)

  const signedIn = response()
  await routes.get('/logout').handler(nodeRequest({ url: '/logout', headers: { cookie } }), signedIn)
  assert.equal(signedIn.out.status, 303)
  assert.equal(signedIn.out.headers.location, './login')
  assert.match(signedIn.out.headers['set-cookie'], /Max-Age=0/)

  // A cross-site hit carries no Strict cookie; it must not clear anything.
  const crossSite = response()
  await routes.get('/logout').handler(nodeRequest({ url: '/logout' }), crossSite)
  assert.equal(crossSite.out.status, 303)
  assert.equal(crossSite.out.headers['set-cookie'], undefined)
  dispose(effects)
})

test('API token access is refused', async () => {
  const { connection, effects } = await setup()
  assert.equal(connection.browserAuth.authenticateApi({}), undefined)
  const res = response()
  connection.browserAuth.authorizeConnect({}, res)
  assert.equal(res.out.status, 401)
  dispose(effects)
})

test('an invalid config leaves the original authentication untouched', async () => {
  const passwordHash = await hashPassword(PASSWORD)
  const original = { isAuthenticated: () => false, authorizeIndex: () => false, authenticateApi: () => undefined, authorizeConnect() {}, authenticatedUrl: base => base }
  const connection = { browserAuth: original }
  const routes = new Map()
  const ctx = {
    logger: silent,
    effect(callback) { callback() },
    connection,
    webServer: { protocol: 'https:', register(route) { routes.set(route.path, route); return () => {} } },
  }
  apply(ctx, { username: 'admin', passwordHash: 'garbage' })
  assert.equal(connection.browserAuth, original)
  assert.equal(routes.size, 0)
})

test('the signing secret comes from the install, not from the password hash alone', async () => {
  const first = await setup()
  const login = response()
  await first.routes.get('/login').handler(nodeRequest({
    method: 'POST',
    url: '/login',
    body: new URLSearchParams({ username: 'admin', password: PASSWORD }).toString(),
  }), login)
  const cookie = sessionCookie(login.out)

  // Same password, another $DSH_HOME: a different install secret must not verify it.
  const other = await setup({ passwordHash: first.passwordHash })
  assert.equal(other.connection.browserAuth.isAuthenticated({ headers: { host: HOST, cookie } }), false)

  // Same install and password: the cookie keeps working.
  const same = await setup({ passwordHash: first.passwordHash }, first.home)
  assert.equal(same.connection.browserAuth.isAuthenticated({ headers: { host: HOST, cookie } }), true)

  // Same install, new password: every session is dropped.
  const changed = await setup({}, first.home)
  assert.equal(changed.connection.browserAuth.isAuthenticated({ headers: { host: HOST, cookie } }), false)

  for (const context of [first, other, same, changed]) dispose(context.effects)
})

test('a trusted proxy names the rate-limit client; an untrusted peer cannot', async () => {
  const proxied = await setup({ maxFailures: 2, lockMinutes: 1, trustedProxies: ['127.0.0.1'] })
  const attempt = async (ip, forwarded, context = proxied) => {
    const res = response()
    await context.routes.get('/login').handler(nodeRequest({
      method: 'POST',
      url: '/login',
      ip,
      headers: forwarded === undefined ? {} : { 'x-forwarded-for': forwarded },
      body: new URLSearchParams({ username: 'admin', password: 'nope' }).toString(),
    }), res)
    return res
  }

  await attempt('127.0.0.1', '203.0.113.7')
  await attempt('127.0.0.1', '203.0.113.7')
  assert.equal((await attempt('127.0.0.1', '203.0.113.7')).out.status, 429)
  // Another client behind the same proxy keeps its own bucket.
  assert.equal((await attempt('127.0.0.1', '203.0.113.8')).out.status, 401)
  dispose(proxied.effects)

  // Without the peer listed, a header claim never buys another bucket.
  const direct = await setup({ maxFailures: 2, lockMinutes: 1 })
  await attempt('198.51.100.9', '203.0.113.7', direct)
  await attempt('198.51.100.9', '203.0.113.8', direct)
  assert.equal((await attempt('198.51.100.9', '203.0.113.9', direct)).out.status, 429)
  dispose(direct.effects)
})

test('every redirect stays relative so a prefix mount keeps the flow inside it', async () => {
  const { connection, routes, effects } = await setup()
  const locations = []

  const index = response()
  connection.browserAuth.authorizeIndex(fetchRequest('https://example.test:20443/session/1'), index)
  locations.push(index.out.headers.location)

  const page = response()
  await routes.get('/login').handler(nodeRequest({ url: '/login?next=%2Fsession%2F1' }), page)
  assert.match(String(page.out.body), /action="login"/)

  const posted = response()
  await routes.get('/login').handler(nodeRequest({
    method: 'POST',
    url: '/login',
    body: new URLSearchParams({ username: 'admin', password: PASSWORD, next: '/session/1' }).toString(),
  }), posted)
  locations.push(posted.out.headers.location)

  const logout = response()
  await routes.get('/logout').handler(nodeRequest({ url: '/logout' }), logout)
  locations.push(logout.out.headers.location)

  for (const location of locations) assert.equal(location.startsWith('/'), false, location)
  dispose(effects)
})
