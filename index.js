/**
 * dsh-web-auth — username/password gate for the dsh web profile.
 *
 * The rc.5 line of @deepseek-ai/dsh-client-connection keeps every browser and
 * WebSocket admission decision on one object, `connection.browserAuth`
 * (`HostConnectionService.admit`, `authorizeIndex`, `authorizeConnect` and
 * `authenticatedUrl` all delegate to it). This plugin swaps that object after
 * Connection has provided its service, so the trust fence, Peer model, RPC
 * registry and fetch handlers stay exactly as shipped.
 *
 * The original object is restored when the plugin unloads. If this seam is
 * missing (a future dsh release), the plugin logs an error and leaves the
 * launch-token authentication untouched instead of locking anyone out.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

import {
  clearSessionCookie,
  createSessionSecret,
  createSessionValue,
  deriveSessionSecret,
  equalStrings,
  formatSessionCookie,
  headerOf,
  isPasswordHash,
  parseCookie,
  readSessionValue,
  verifyPassword,
} from './src/session.js'
import { renderLoginPage } from './src/login-page.js'

/** Cordis function-plugin name. */
export const name = 'dsh-web-auth'

/** Both services must exist before the gate is installed. */
export const inject = ['webServer', 'connection']

const LOGIN_PATH = '/login'
const LOGOUT_PATH = '/logout'
const MAX_BODY_BYTES = 16 * 1024
const MAX_NEXT_LENGTH = 2048
const MAX_CONCURRENT_VERIFICATIONS = 4
const BASE_ORIGIN = 'http://dsh.invalid'
const SECRET_FILE_NAME = 'session-secret'
const SECRET_BYTES = 32
const DAY_MS = 24 * 60 * 60 * 1000

const DEFAULTS = Object.freeze({
  sessionDays: 7,
  cookieName: 'dsh_web_auth',
  maxFailures: 5,
  lockMinutes: 10,
  theme: 'auto',
})

/**
 * Install the gate.
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {Record<string, unknown> | undefined} config
 */
export function apply(ctx, config) {
  const report = makeReporter(ctx)
  const settings = readSettings(config, report)
  if (settings === undefined) return

  const connection = Reflect.get(ctx, 'connection')
  const webServer = Reflect.get(ctx, 'webServer')
  const original = connection?.browserAuth
  if (typeof original?.isAuthenticated !== 'function' || typeof original?.authorizeIndex !== 'function') {
    report.error(
      'dsh-web-auth: connection.browserAuth is not the 0.2.2 shape this plugin replaces; '
      + 'password login stays DISABLED and the launch-token gate remains in charge.',
    )
    return
  }

  const installSecret = loadInstallSecret(report)
  if (installSecret === undefined) return
  const secret = deriveSessionSecret(settings.passwordHash, installSecret)
  const gate = createGate({ settings, secret, webServer, report })

  // Routes first: a route collision must fail the plugin before authentication
  // is replaced, so the original gate keeps working.
  ctx.effect(() => {
    const disposers = []
    try {
      disposers.push(webServer.register({ kind: 'exact', path: LOGIN_PATH, handler: guard(gate.handleLogin, report) }))
      disposers.push(webServer.register({ kind: 'exact', path: LOGOUT_PATH, handler: guard(gate.handleLogout, report) }))
    } catch (error) {
      for (const dispose of disposers.reverse()) dispose()
      throw error
    }
    return () => { for (const dispose of disposers.reverse()) dispose() }
  }, 'dsh-web-auth: login routes')

  const auth = {
    isAuthenticated: request => gate.verify(request),
    authenticateApi: () => undefined,
    authorizeIndex: (request, response) => gate.authorizeIndex(request, response),
    authorizeConnect: (_request, response) => gate.rejectConnect(response),
    authenticatedUrl: baseUrl => baseUrl,
  }

  connection.browserAuth = auth
  ctx.effect(() => () => {
    if (connection.browserAuth === auth) connection.browserAuth = original
  }, 'dsh-web-auth: restore connection authentication')

  report.info(`dsh-web-auth: password login active for user "${settings.username}"`)
}

/**
 * Validate the row config. Returning undefined leaves the launch-token gate in
 * place; that is the safe failure mode, never an unauthenticated surface.
 * @param {unknown} config
 * @param {ReturnType<typeof makeReporter>} report
 */
function readSettings(config, report) {
  const value = config !== null && typeof config === 'object' ? config : {}
  const username = typeof value.username === 'string' ? value.username.trim() : ''
  if (username === '' || username.length > 64) {
    report.error('dsh-web-auth: config.username must be a non-empty string of at most 64 characters.')
    return undefined
  }
  const passwordHash = typeof value.passwordHash === 'string' ? value.passwordHash.trim() : ''
  if (!isPasswordHash(passwordHash)) {
    report.error(
      'dsh-web-auth: config.passwordHash is missing or malformed. '
      + 'Generate one with: node tools/hash-password.js',
    )
    return undefined
  }
  const sessionDays = readNumber(value.sessionDays, DEFAULTS.sessionDays, 1, 365)
  if (sessionDays === undefined) {
    report.error('dsh-web-auth: config.sessionDays must be a number from 1 through 365.')
    return undefined
  }
  const maxFailures = readNumber(value.maxFailures, DEFAULTS.maxFailures, 1, 100)
  if (maxFailures === undefined) {
    report.error('dsh-web-auth: config.maxFailures must be a number from 1 through 100.')
    return undefined
  }
  const lockMinutes = readNumber(value.lockMinutes, DEFAULTS.lockMinutes, 1, 1440)
  if (lockMinutes === undefined) {
    report.error('dsh-web-auth: config.lockMinutes must be a number from 1 through 1440.')
    return undefined
  }
  const cookieName = typeof value.cookieName === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(value.cookieName)
    ? value.cookieName
    : DEFAULTS.cookieName
  const theme = value.theme === 'light' || value.theme === 'dark' ? value.theme : DEFAULTS.theme
  const trustedProxies = readTrustedProxies(value.trustedProxies)
  if (trustedProxies === undefined) {
    report.error('dsh-web-auth: config.trustedProxies must be an array of IP addresses; X-Forwarded-For is read only from them.')
    return undefined
  }
  return {
    username,
    passwordHash,
    sessionDays,
    maxFailures: Math.floor(maxFailures),
    lockMinutes,
    cookieName,
    theme,
    trustedProxies,
    maxAgeMs: Math.floor(sessionDays * DAY_MS),
  }
}

/**
 * The listeners allowed to name the client in X-Forwarded-For.
 * @param {unknown} value
 * @returns {string[] | undefined}
 */
function readTrustedProxies(value) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) return undefined
  const addresses = []
  for (const entry of value) {
    if (typeof entry !== 'string' || entry.trim() === '') return undefined
    addresses.push(normalizeIp(entry))
  }
  return addresses
}

/**
 * @param {unknown} value
 * @param {number} fallback
 * @param {number} min
 * @param {number} max
 * @returns {number | undefined}
 */
function readNumber(value, fallback, min, max) {
  if (value === undefined || value === null) return fallback
  const number = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(number) || number < min || number > max) return undefined
  return number
}

/**
 * Build the request-side gate (session verification, login page, redirects).
 */
function createGate({ settings, secret, webServer, report }) {
  /** @type {Map<string, { fails: number, until: number }>} */
  const attempts = new Map()
  /** Verifications in flight; scrypt is deliberately expensive, so bound it. */
  let verifying = 0

  const secure = () => {
    try {
      return webServer.protocol === 'https:'
    } catch {
      return false
    }
  }

  if (!secure()) {
    report.warn(
      'dsh-web-auth: the webserver does not serve TLS; the session cookie cannot be marked Secure '
      + 'and the password crosses the network in clear text.',
    )
  }

  /**
   * @param {{ headers?: unknown }} request
   * @returns {boolean}
   */
  function verify(request) {
    try {
      const host = headerOf(request, 'host')
      if (host === undefined || host === '') return false
      const cookie = parseCookie(headerOf(request, 'cookie') ?? '', settings.cookieName)
      if (cookie === undefined) return false
      return readSessionValue(cookie, secret, {
        user: settings.username,
        host,
        now: Date.now(),
        maxAgeMs: settings.maxAgeMs,
      })
    } catch {
      return false
    }
  }

  /**
   * @param {{ headers?: unknown, url?: string }} request
   * @param {{ writeHead: Function, end: Function }} response
   * @returns {boolean}
   */
  function authorizeIndex(request, response) {
    if (verify(request)) return true
    const next = nextTarget(request)
    const location = next === '' || next === '/'
      ? './login'
      : `./login?next=${encodeURIComponent(next)}`
    response.writeHead(303, {
      location,
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    })
    response.end()
    return false
  }

  /** @param {{ writeHead: Function, end: Function }} response */
  function rejectConnect(response) {
    response.writeHead(401, {
      'cache-control': 'no-store',
      'content-type': 'text/plain; charset=utf-8',
    })
    response.end('dsh-web-auth: API token access is disabled; sign in through the web UI.\n')
  }

  /** @param {import('node:http').IncomingMessage} req */
  async function handleLogin(req, res) {
    const method = req.method ?? 'GET'
    const locale = pickLocale(req.headers['accept-language'])
    const page = (status, input = {}, headOnly = false, headers = {}) => sendPage(
      res,
      status,
      { locale, theme: settings.theme, ...input },
      headOnly,
      headers,
    )

    if (method === 'GET' || method === 'HEAD') {
      if (verify(req)) {
        redirect(res, relativeLocation(requestedTarget(req, '/')))
        return
      }
      // The requested path lives in the query, not in the /login URL itself.
      page(200, { next: queryNext(req) }, method === 'HEAD')
      return
    }
    if (method !== 'POST') {
      res.writeHead(405, { allow: 'GET, HEAD, POST', 'cache-control': 'no-store' })
      res.end()
      return
    }

    const ip = clientIp(req, settings.trustedProxies)
    const lockedFor = lockRemaining(ip, Date.now())
    if (lockedFor > 0) {
      page(429, { error: 'locked' }, false, {
        'retry-after': String(Math.max(1, Math.ceil(lockedFor / 1000))),
      })
      return
    }

    let form
    try {
      form = new URLSearchParams(await readBody(req, MAX_BODY_BYTES))
    } catch {
      page(413, { error: 'tooLarge' })
      return
    }

    const username = (form.get('username') ?? '').trim()
    const password = form.get('password') ?? ''
    const next = safeNext(form.get('next') ?? '')

    // The form is novalidate: empty fields come back here for the styled error
    // box instead of the browser's native validation bubble.
    if (username === '') {
      page(400, { error: 'missingUsername', next })
      return
    }
    if (password === '') {
      page(400, { error: 'missingPassword', username, next })
      return
    }

    // scrypt is deliberately expensive: bound how many run at once so a flood
    // of guesses cannot pin the CPU.
    if (verifying >= MAX_CONCURRENT_VERIFICATIONS) {
      page(503, { error: 'unavailable' }, false, { 'retry-after': '2' })
      return
    }
    let accepted = false
    verifying += 1
    try {
      // The hash runs even for an unknown username: short-circuiting would
      // answer tens of milliseconds faster than a wrong password and expose
      // the account name.
      const passwordMatches = await verifyPassword(password, settings.passwordHash)
      accepted = equalStrings(username, settings.username) && passwordMatches
    } finally {
      verifying -= 1
    }
    if (!accepted) {
      noteFailure(ip, Date.now())
      page(401, { error: 'invalid', username, next })
      return
    }

    noteSuccess(ip)
    const now = Date.now()
    const expiresAt = now + settings.maxAgeMs
    const host = headerOf(req, 'host') ?? ''
    const value = createSessionValue(secret, { user: settings.username, host, expiresAt })
    redirect(res, relativeLocation(next), {
      'set-cookie': formatSessionCookie(settings.cookieName, value, {
        maxAgeSeconds: Math.floor(settings.maxAgeMs / 1000),
        expiresAt,
        secure: secure(),
      }),
    })
  }

  /** @param {import('node:http').IncomingMessage} req */
  async function handleLogout(req, res) {
    const method = req.method ?? 'GET'
    if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
      res.writeHead(405, { allow: 'GET, HEAD, POST', 'cache-control': 'no-store' })
      res.end()
      return
    }
    // Only a request that actually carries this browser's session may clear it.
    // A cross-site image or link arrives without the Strict cookie, so it can
    // no longer force a logout.
    redirect(res, './login', verify(req)
      ? { 'set-cookie': clearSessionCookie(settings.cookieName, secure()) }
      : {})
  }

  /**
   * Milliseconds the client stays locked out; 0 when it may try again.
   * @param {string} ip
   * @param {number} now
   */
  function lockRemaining(ip, now) {
    const entry = attempts.get(ip)
    if (entry === undefined || entry.until <= now) return 0
    return entry.until - now
  }

  /**
   * @param {string} ip
   * @param {number} now
   */
  function noteFailure(ip, now) {
    const entry = attempts.get(ip) ?? { fails: 0, until: 0 }
    entry.fails += 1
    if (entry.fails >= settings.maxFailures) {
      entry.fails = 0
      entry.until = now + settings.lockMinutes * 60_000
    }
    attempts.set(ip, entry)
    if (attempts.size > 512) {
      for (const [key, value] of attempts) {
        if (value.until <= now) attempts.delete(key)
      }
    }
    report.warn(`dsh-web-auth: failed login from ${ip}`)
  }

  /** @param {string} ip */
  function noteSuccess(ip) {
    attempts.delete(ip)
    report.info(`dsh-web-auth: login succeeded from ${ip}`)
  }

  return { verify, authorizeIndex, rejectConnect, handleLogin, handleLogout }
}

/**
 * @param {Function} handler
 * @param {ReturnType<typeof makeReporter>} report
 */
function guard(handler, report) {
  return (req, res) => Promise.resolve()
    .then(() => handler(req, res))
    .catch((error) => {
      report.error('dsh-web-auth: request failed', error)
      if (res.headersSent === true) {
        try { res.end() } catch { /* the peer already disconnected */ }
        return
      }
      try {
        res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
        res.end('dsh-web-auth: internal error\n')
      } catch { /* the peer already disconnected */ }
    })
}

/**
 * @param {import('node:http').ServerResponse} res
 * @param {string} location
 * @param {Record<string, string>} [headers]
 */
function redirect(res, location, headers = {}) {
  res.writeHead(303, {
    location,
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    ...headers,
  })
  res.end()
}

/**
 * @param {import('node:http').ServerResponse} res
 * @param {number} status
 * @param {{ error?: string, username?: string, next?: string }} input
 * @param {boolean} [headOnly]
 * @param {Record<string, string>} [headers]
 */
function sendPage(res, status, input, headOnly = false, headers = {}) {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ...headers,
  })
  res.end(headOnly ? undefined : renderLoginPage(input))
}

/**
 * Read a bounded request body.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} limit
 * @returns {Promise<string>}
 */
async function readBody(req, limit) {
  let size = 0
  const chunks = []
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    size += buffer.length
    if (size > limit) throw new Error('request body too large')
    chunks.push(buffer)
  }
  return Buffer.concat(chunks).toString('utf8')
}

/**
 * The address a rate-limit bucket is charged to. Only a listed proxy may name
 * the client, and only through the rightmost X-Forwarded-For entry it appended:
 * entries to its left are whatever the client claimed.
 * @param {import('node:http').IncomingMessage} req
 * @param {readonly string[]} trustedProxies
 * @returns {string}
 */
function clientIp(req, trustedProxies) {
  const peer = normalizeIp(req.socket?.remoteAddress ?? '')
  if (peer === '') return 'unknown'
  if (!trustedProxies.includes(peer)) return peer
  const forwarded = headerOf(req, 'x-forwarded-for')
  if (forwarded === undefined) return peer
  const candidate = forwarded.split(',').at(-1)?.trim() ?? ''
  if (!/^[0-9A-Fa-f:.]{2,45}$/.test(candidate)) return peer
  return normalizeIp(candidate)
}

/**
 * One spelling for an IP literal: lower case, without the IPv4-mapped prefix a
 * dual-stack listener reports.
 * @param {unknown} value
 * @returns {string}
 */
function normalizeIp(value) {
  const address = String(value).trim().toLowerCase()
  return address.startsWith('::ffff:') ? address.slice('::ffff:'.length) : address
}

/**
 * The per-install signing secret, created on first use below `$DSH_HOME`.
 * Deleting the file rotates the secret and drops every session.
 * @param {ReturnType<typeof makeReporter>} report
 * @returns {Buffer | undefined}
 */
function loadInstallSecret(report) {
  const path = join(dshHome(), 'dsh-web-auth', SECRET_FILE_NAME)
  try {
    const stored = Buffer.from(readFileSync(path, 'utf8').trim(), 'base64url')
    if (stored.length === SECRET_BYTES) return stored
    report.warn(`dsh-web-auth: ${path} does not hold a ${SECRET_BYTES}-byte secret; regenerating it drops every session.`)
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      report.error(`dsh-web-auth: cannot read the session secret at ${path}.`, error)
      return undefined
    }
  }
  const created = createSessionSecret()
  try {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, `${created.toString('base64url')}\n`, { mode: 0o600 })
  } catch (error) {
    report.error(`dsh-web-auth: cannot create the session secret at ${path}; password login stays DISABLED.`, error)
    return undefined
  }
  return created
}

/**
 * `$DSH_HOME`, or `~/.dsh`, as the harness itself resolves it.
 * @returns {string}
 */
function dshHome() {
  const configured = process.env.DSH_HOME?.trim()
  return configured === undefined || configured === '' ? join(homedir(), '.dsh') : configured
}

/**
 * A Location relative to the URL the browser asked for. A mount proxy serves
 * the app under a prefix and strips it before this plugin sees the request, so
 * an absolute `/login` would walk out of the mount.
 * @param {string} next
 * @returns {string}
 */
function relativeLocation(next) {
  if (next === '' || next === '/') return './'
  return `./${next.slice(1)}`
}

/**
 * Pick the page language from the browser's Accept-Language header.
 * @param {unknown} header
 * @returns {'zh' | 'en'}
 */
function pickLocale(header) {
  if (typeof header !== 'string') return 'en'
  for (const part of header.split(',')) {
    const tag = part.split(';')[0]?.trim().toLowerCase() ?? ''
    if (tag.startsWith('zh')) return 'zh'
    if (tag.startsWith('en')) return 'en'
  }
  return 'en'
}

/**
 * The path an unauthenticated request was asking for, without a launch token.
 * @param {{ url?: string }} request
 * @returns {string}
 */
function nextTarget(request) {
  return safeNext(requestedTarget(request, '/'))
}

/**
 * The `next` parameter a login request carries in its own query string.
 * @param {{ url?: string }} request
 * @returns {string}
 */
function queryNext(request) {
  const raw = typeof request?.url === 'string' ? request.url : ''
  try {
    return safeNext(new URL(raw, BASE_ORIGIN).searchParams.get('next') ?? '')
  } catch {
    return ''
  }
}

/**
 * @param {{ url?: string }} request
 * @param {string} fallback
 * @returns {string}
 */
function requestedTarget(request, fallback) {
  const raw = typeof request?.url === 'string' ? request.url : ''
  if (raw === '') return fallback
  try {
    const url = new URL(raw, BASE_ORIGIN)
    return safeNext(url.pathname + url.search) || fallback
  } catch {
    return fallback
  }
}

/**
 * Accept only same-origin absolute paths. Drops any launch token so it never
 * lands in the login URL, the address bar or the history.
 *
 * The path is checked AFTER URL normalization, because normalization can turn a
 * path that looks local into a protocol-relative one: `/..//evil.example`
 * parses as this origin but has the pathname `//evil.example`.
 * @param {unknown} raw
 * @returns {string}
 */
function safeNext(raw) {
  if (typeof raw !== 'string') return ''
  if (raw === '' || raw.length > MAX_NEXT_LENGTH) return ''
  if (!raw.startsWith('/')) return ''
  if (/[\u0000-\u001f\u007f]/.test(raw)) return ''
  let url
  try {
    url = new URL(raw, BASE_ORIGIN)
  } catch {
    return ''
  }
  if (url.origin !== BASE_ORIGIN) return ''
  url.searchParams.delete('token')
  if (!url.pathname.startsWith('/') || url.pathname.startsWith('//')) return ''
  const target = url.pathname + url.search
  if (target === LOGIN_PATH || target.startsWith(`${LOGIN_PATH}?`)) return ''
  return target
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 */
function makeReporter(ctx) {
  const logger = ctx?.logger
  const write = (level) => (message, error) => {
    try {
      if (typeof logger?.[level] === 'function') {
        logger[level](message, error)
        return
      }
    } catch { /* fall through to the console */ }
    const line = `[dsh-web-auth] ${message}`
    if (level === 'error') console.error(line, error ?? '')
    else if (level === 'warn') console.warn(line)
    else console.log(line)
  }
  return { info: write('info'), warn: write('warn'), error: write('error') }
}
