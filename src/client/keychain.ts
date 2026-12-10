/**
 * OS keychain access for custody secrets.
 *
 * The custody backend in ./custody.ts keeps the whole custody document (both
 * secrets) as one keychain item. This module is only the platform shim: find
 * the tool the OS ships and read or write one secret per account. No
 * dependency is added.
 *
 *   macOS: `security` (login keychain)
 *   Linux: `secret-tool` (Secret Service / libsecret)
 *
 * Where neither tool exists, `detectSecretStore()` returns null and custody
 * falls back to the 0600 file (defaultCustodyBackend in ./custody.ts).
 *
 * macOS note: `security` takes the secret as a command argument because it has
 * no non-interactive stdin form. For the brief moment the command runs, the
 * text is visible in the process list to the same user. The item is still
 * protected by the login keychain at rest, which is the property this backend
 * exists for. `secret-tool` takes the secret on stdin instead.
 */

import { spawnSync } from 'node:child_process'
import { accessSync, constants } from 'node:fs'
import { delimiter, join } from 'node:path'

/** The keychain service name both drivers store items under. */
const SERVICE = 'signet'

/** One platform tool, reduced to the two operations custody needs. */
export interface SecretStore {
  /** Driver label for messages, e.g. `macos-keychain`. */
  readonly name: string
  /** The stored secret, or null when the account has no item. */
  read(account: string): string | null
  /** Store (or replace) the account's secret. Throws on failure. */
  write(account: string, secret: string): void
}

export type ExecResult = { code: number; stdout: string; stderr: string }
export type Exec = (file: string, args: string[], input?: string) => ExecResult

/** Run a tool, capturing its output as text. Missing tools surface as a code. */
export const defaultExec: Exec = (file, args, input) => {
  const r = spawnSync(file, args, { input, encoding: 'utf8' })
  return {
    code: r.status ?? 127,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? r.error?.message ?? '',
  }
}

/** One trailing newline, as both tools append it. Secrets carry none. */
const stripNewline = (s: string) => s.replace(/\r?\n$/, '')

/** A failed write must not vanish silently: say how to stay on the file. */
const writeError = (tool: string, r: ExecResult) =>
  new Error(
    `OS keychain write failed (${tool} exit ${r.code}): ${r.stderr.trim()}. ` +
      'Set SIGNET_CUSTODY=file to keep custody in the 0600 file instead.',
  )

/**
 * macOS login keychain. `add-generic-password -U` replaces an existing item;
 * `find-generic-password` exits 44 when the item does not exist.
 */
export function macosSecretStore(exec: Exec = defaultExec): SecretStore {
  return {
    name: 'macos-keychain',
    read(account) {
      const r = exec('security', ['find-generic-password', '-s', SERVICE, '-a', account, '-w'])
      if (r.code === 0) return stripNewline(r.stdout)
      if (r.code === 44) return null
      throw new Error(`OS keychain read failed (security exit ${r.code}): ${r.stderr.trim()}`)
    },
    write(account, secret) {
      const r = exec('security', [
        'add-generic-password',
        '-U',
        '-s',
        SERVICE,
        '-a',
        account,
        '-w',
        secret,
      ])
      if (r.code !== 0) throw writeError('security', r)
    },
  }
}

/**
 * Linux Secret Service via `secret-tool`. The secret goes in on stdin, so it
 * never appears in argv. `lookup` exits 1 when no item matches.
 */
export function libsecretStore(exec: Exec = defaultExec): SecretStore {
  const attrs = ['service', SERVICE]
  return {
    name: 'libsecret',
    read(account) {
      const r = exec('secret-tool', ['lookup', ...attrs, 'account', account])
      if (r.code === 0) return stripNewline(r.stdout)
      if (r.code === 1) return null
      throw new Error(`OS keychain read failed (secret-tool exit ${r.code}): ${r.stderr.trim()}`)
    },
    write(account, secret) {
      const r = exec(
        'secret-tool',
        ['store', '--label', 'signet custody', ...attrs, 'account', account],
        secret,
      )
      if (r.code !== 0) throw writeError('secret-tool', r)
    },
  }
}

export type DetectOptions = {
  platform?: NodeJS.Platform
  /** PATH value; defaults to process.env.PATH. */
  pathEnv?: string
  /** Probe for a candidate tool path. */
  isExecutable?: (path: string) => boolean
}

/**
 * The keychain driver this machine supports, or null. Detection is a PATH
 * scan: it does not start the tool, so a locked keychain or a missing D-Bus
 * session is not an error here - it surfaces when custody is read or written.
 */
export function detectSecretStore(opts: DetectOptions = {}): SecretStore | null {
  const platform = opts.platform ?? process.platform
  const tool = platform === 'darwin' ? 'security' : platform === 'linux' ? 'secret-tool' : null
  if (!tool) return null

  const isExecutable =
    opts.isExecutable ??
    ((p: string) => {
      try {
        accessSync(p, constants.X_OK)
        return true
      } catch {
        return false
      }
    })
  const pathEnv = opts.pathEnv ?? process.env.PATH ?? ''
  const found = pathEnv
    .split(delimiter)
    .filter(Boolean)
    .some(dir => isExecutable(join(dir, tool)))
  if (!found) return null

  return tool === 'security' ? macosSecretStore() : libsecretStore()
}
