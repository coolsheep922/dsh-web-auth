import { writeFileSync } from 'node:fs'
import { renderLoginPage } from '../src/login-page.js'

for (const theme of ['light', 'dark']) {
  writeFileSync(
    new URL(`./wordmark-${theme}.html`, import.meta.url),
    renderLoginPage({ locale: 'zh', theme }),
    'utf8',
  )
}
writeFileSync(
  new URL('./wordmark-error.html', import.meta.url),
  renderLoginPage({ locale: 'zh', theme: 'light', error: 'invalid', username: 'admin', next: '/projects/alpha' }),
  'utf8',
)
writeFileSync(
  new URL('./wordmark-empty.html', import.meta.url),
  renderLoginPage({ locale: 'zh', theme: 'light', error: 'missingPassword', username: 'admin' }),
  'utf8',
)
console.log('rendered wordmark-light, wordmark-dark, wordmark-error, wordmark-empty')
