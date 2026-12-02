/**
 * Self-contained login page using the official DeepSeek Harness design tokens
 * (packages/client/ui-theme/src/styles/design-platform.css). No client
 * JavaScript, no external assets: it renders before the Web UI bundle loads.
 *
 * The page is the wordmark + card presentation: the official deepseek /
 * HARNESS wordmark over a settings-style surface, then the form.
 */

import { BRAND_WORDMARK_SVG } from './wordmark.js'

const COPY = {
  zh: {
    lang: 'zh-CN',
    title: '登录 · DeepSeek Harness',
    username: '用户名',
    password: '密码',
    submit: '登录',
    errors: {
      invalid: '用户名或密码不正确',
      missingUsername: '请输入用户名',
      missingPassword: '请输入密码',
      locked: '尝试次数过多，请稍后再试',
      tooLarge: '请求无法处理，请重试',
      unavailable: '认证暂时不可用',
    },
  },
  en: {
    lang: 'en',
    title: 'Sign in · DeepSeek Harness',
    username: 'Username',
    password: 'Password',
    submit: 'Sign in',
    errors: {
      invalid: 'Incorrect username or password',
      missingUsername: 'Enter your username',
      missingPassword: 'Enter your password',
      locked: 'Too many attempts. Try again later.',
      tooLarge: 'The request could not be processed. Try again.',
      unavailable: 'Authentication is temporarily unavailable.',
    },
  },
}

/*
 * Light values come from the official token sheet (body, design-platform.css);
 * the dark block repeats the aliases those tokens resolve to under
 * body[data-ds-dark-theme]. The page cannot assume the Web UI is loaded, so it
 * carries the values itself instead of importing the client stylesheet.
 * --dsw-specific-login-input is the token the product reserves for login
 * fields; --dsw-alias-label-primary-inverted is the wordmark badge's text.
 */
const STYLE = `
  :root {
    color-scheme: light;
    --bg: #ffffff;
    --card: #ffffff;
    --field: #f9fafb;
    --stroke: rgba(0, 0, 0, 0.16);
    --label: #0f1115;
    --label-3: #81858c;
    --placeholder: #adb2b8;
    --button: #0f1115;
    --button-hover: #3c3c3d;
    --on-button: #ffffff;
    --focus: #4176e6;
    --error: #ec1313;
    --error-bg: rgba(236, 19, 19, 0.08);
    --shadow: 0 0 0 0.5px rgba(0, 0, 0, 0.04), 0 4px 16px rgba(0, 0, 0, 0.03), 0 0 24px rgba(0, 0, 0, 0.03);
    --dsw-alias-label-primary-inverted: #ffffff;
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
      "Hiragino Sans GB", "Microsoft YaHei", "Helvetica Neue", Helvetica, Arial, sans-serif;
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme]) {
      color-scheme: dark;
      --bg: #151517;
      --card: #2c2c2e;
      --field: #1b1b1c;
      --stroke: rgba(255, 255, 255, 0.2);
      --label: #f9fafb;
      --label-3: #adb2b8;
      --placeholder: #81858c;
      --button: #f9fafb;
      --button-hover: #ebedf2;
      --on-button: #0f1115;
      --focus: #5686fe;
      --error: #f25a5a;
      --error-bg: rgba(242, 90, 90, 0.12);
      --shadow: 0 0 0 0.5px rgba(255, 255, 255, 0.06), 0 4px 16px rgba(0, 0, 0, 0.18), 0 0 24px rgba(0, 0, 0, 0.12);
      --dsw-alias-label-primary-inverted: #353536;
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --bg: #151517;
    --card: #2c2c2e;
    --field: #1b1b1c;
    --stroke: rgba(255, 255, 255, 0.2);
    --label: #f9fafb;
    --label-3: #adb2b8;
    --placeholder: #81858c;
    --button: #f9fafb;
    --button-hover: #ebedf2;
    --on-button: #0f1115;
    --focus: #5686fe;
    --error: #f25a5a;
    --error-bg: rgba(242, 90, 90, 0.12);
    --shadow: 0 0 0 0.5px rgba(255, 255, 255, 0.06), 0 4px 16px rgba(0, 0, 0, 0.18), 0 0 24px rgba(0, 0, 0, 0.12);
    --dsw-alias-label-primary-inverted: #353536;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    background: var(--bg);
    color: var(--label);
    font: 14px/22px var(--font);
    -webkit-font-smoothing: antialiased;
  }
  main {
    width: 100%;
    max-width: 360px;
    padding: 28px;
    border: 0.5px solid var(--stroke);
    border-radius: 16px;
    background: var(--card);
    box-shadow: var(--shadow);
  }
  .wordmark {
    display: flex;
    justify-content: center;
    margin: 0 0 28px;
    color: var(--label);
  }
  .wordmark svg { display: block; width: 182px; height: 24px; }
  .error {
    margin: 0 0 16px;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--error-bg);
    color: var(--error);
    font-size: 12px;
    line-height: 18px;
  }
  .field { margin: 0 0 16px; }
  label { display: block; margin: 0 0 6px; font-size: 13px; line-height: 20px; font-weight: 500; color: var(--label); }
  input {
    width: 100%;
    height: 36px;
    padding: 0 12px;
    border: 0.5px solid var(--stroke);
    border-radius: 12px;
    background: var(--field);
    color: var(--label);
    font: inherit;
    outline: none;
    transition: border-color 0.15s;
  }
  input::placeholder { color: var(--placeholder); }
  input:focus { border-color: var(--focus); }
  input[aria-invalid="true"] { border-color: var(--error); }
  .field-error { margin: 6px 0 0; color: var(--error); font-size: 12px; line-height: 18px; }
  input:-webkit-autofill {
    -webkit-text-fill-color: var(--label);
    box-shadow: 0 0 0 1000px var(--field) inset;
  }
  button {
    width: 100%;
    height: 36px;
    margin-top: 8px;
    border: 0;
    border-radius: 12px;
    background: var(--button);
    color: var(--on-button);
    font: inherit;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.15s;
  }
  button:hover { background: var(--button-hover); }
  button:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  @media (max-width: 420px) {
    body { padding: 16px; }
    main { padding: 24px 20px; }
  }
`

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

/**
 * Render the sign-in page.
 * @param {{
 *   error?: 'invalid' | 'missingUsername' | 'missingPassword' | 'locked' | 'tooLarge' | 'unavailable' | '' | undefined,
 *   username?: string | undefined,
 *   next?: string | undefined,
 *   locale?: 'zh' | 'en' | undefined,
 *   theme?: 'auto' | 'light' | 'dark' | undefined,
 * }} [input]
 * @returns {string}
 */
export function renderLoginPage({
  error = '',
  username = '',
  next = '',
  locale = 'zh',
  theme = 'auto',
} = {}) {
  const copy = COPY[locale] ?? COPY.zh
  // Empty-field errors belong under their field, like the product's ConfigField;
  // every other failure is a banner above the form.
  const missingField = error === 'missingUsername'
    ? 'username'
    : error === 'missingPassword' ? 'password' : ''
  const alert = error !== '' && missingField === ''
    ? `<p class="error" role="alert">${escapeHtml(copy.errors[error] ?? copy.errors.invalid)}</p>`
    : ''
  const usernameError = missingField === 'username'
    ? `<p class="field-error" id="username-error" role="alert">${copy.errors.missingUsername}</p>`
    : ''
  const passwordError = missingField === 'password'
    ? `<p class="field-error" id="password-error" role="alert">${copy.errors.missingPassword}</p>`
    : ''
  const usernameInvalid = missingField === 'username'
    ? ' aria-invalid="true" aria-describedby="username-error"'
    : ''
  const passwordInvalid = missingField === 'password'
    ? ' aria-invalid="true" aria-describedby="password-error"'
    : ''
  const nextField = next === ''
    ? ''
    : `<input type="hidden" name="next" value="${escapeHtml(next)}">`
  // First visit: focus the empty username. After a failed attempt the username
  // is already filled, so focus the password instead.
  const usernameFocus = username === '' ? ' autofocus' : ''
  const passwordFocus = username === '' ? '' : ' autofocus'
  const themeAttribute = theme === 'dark'
    ? ' data-theme="dark"'
    : theme === 'light' ? ' data-theme="light"' : ''
  return `<!doctype html>
<html lang="${copy.lang}"${themeAttribute}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${copy.title}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
  <div class="wordmark" role="img" aria-label="DeepSeek Harness">${BRAND_WORDMARK_SVG}</div>
  ${alert}
  <form method="post" action="/login" autocomplete="on" novalidate>
    ${nextField}
    <div class="field">
      <label for="username">${copy.username}</label>
      <input id="username" name="username" type="text" value="${escapeHtml(username)}"
        autocomplete="username" autocapitalize="none" spellcheck="false" required${usernameFocus}${usernameInvalid}>
      ${usernameError}
    </div>
    <div class="field">
      <label for="password">${copy.password}</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required${passwordFocus}${passwordInvalid}>
      ${passwordError}
    </div>
    <button type="submit">${copy.submit}</button>
  </form>
</main>
</body>
</html>`
}
