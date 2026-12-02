#!/usr/bin/env node
/**
 * Generate a scrypt hash for dsh-web-auth's `passwordHash` setting.
 *
 *   node tools/hash-password.js           # prompt twice, input hidden
 *   printf '%s' 'my password' | node tools/hash-password.js --stdin
 */

import { hashPassword } from '../src/session.js'

const args = process.argv.slice(2)

if (args.includes('--help') || args.includes('-h')) {
  console.log('usage: node tools/hash-password.js [--stdin]')
  process.exit(0)
}

const fromStdin = args.includes('--stdin')

async function main() {
  let password
  if (fromStdin) {
    password = (await readAll(process.stdin)).replace(/\r?\n$/, '')
  } else {
    if (process.stdin.isTTY !== true) {
      console.error('dsh-web-auth: no terminal for a hidden prompt; pipe the password with --stdin instead.')
      process.exitCode = 1
      return
    }
    password = await prompt('Password: ')
    const confirmation = await prompt('Confirm:  ')
    if (password !== confirmation) {
      console.error('dsh-web-auth: passwords do not match.')
      process.exitCode = 1
      return
    }
  }
  if (password.length === 0) {
    console.error('dsh-web-auth: refusing an empty password.')
    process.exitCode = 1
    return
  }
  if (password.length < 8) {
    console.error('dsh-web-auth: warning: this password is shorter than 8 characters.')
  }
  process.stdout.write(await hashPassword(password) + '\n')
}

/** @param {NodeJS.ReadStream} stream */
function readAll(stream) {
  return new Promise((resolve, reject) => {
    const chunks = []
    stream.on('data', chunk => chunks.push(Buffer.from(chunk)))
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    stream.on('error', reject)
  })
}

/** @param {string} label */
function prompt(label) {
  return new Promise(resolve => {
    const stdin = process.stdin
    process.stdout.write(label)
    stdin.setRawMode(true)
    stdin.resume()
    stdin.setEncoding('utf8')
    let value = ''
    const finish = () => {
      stdin.setRawMode(false)
      stdin.pause()
      stdin.off('data', onData)
      process.stdout.write('\n')
    }
    /** @param {string} chunk */
    const onData = chunk => {
      for (const character of chunk) {
        if (character === '\r' || character === '\n') {
          finish()
          resolve(value)
          return
        }
        if (character === '\u0003') {
          finish()
          process.exit(130)
        }
        if (character === '\u007f' || character === '\b') {
          value = value.slice(0, -1)
          continue
        }
        if (character === '\u001b') continue
        value += character
      }
    }
    stdin.on('data', onData)
  })
}

await main()
