/**
 * Keychain custody backend (SN-101).
 *
 * The OS keychain itself is never touched: every test drives the backend with
 * an in-memory SecretStore, and the drivers with a fake exec. What is covered
 * is the custody logic that matters: one item per state dir, migration from
 * an existing 0600 file, removal of the plaintext copy only after a verified
 * write, and fail-closed reads of a damaged item.
 */

import { describe, expect, test } from 'bun:test'
import { existsSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type CustodySecrets,
  custodyBackendKind,
  defaultCustodyBackend,
  FileCustodyBackend,
  KeychainCustodyBackend,
} from '../src/client/custody.ts'
import { generateIdentity, namespaceFor } from '../src/client/identity.ts'
import {
  detectSecretStore,
  type Exec,
  libsecretStore,
  macosSecretStore,
  type SecretStore,
} from '../src/client/keychain.ts'

class MemoryStore implements SecretStore {
  readonly name = 'memory-keychain'
  readonly items = new Map<string, string>()
  read(account: string): string | null {
    return this.items.get(account) ?? null
  }
  write(account: string, secret: string): void {
    this.items.set(account, secret)
  }
}

function fixture(): CustodySecrets {
  const id = generateIdentity()
  return {
    version: 1,
    genesisDid: id.did,
    passphrase: 'test-passphrase',
    pkcs8: id.pkcs8.toString('base64'),
    attestations: [],
    manifestSeqs: { [namespaceFor(id.did)]: 2 },
  }
}

function backendPair() {
  const dir = mkdtempSync(join(tmpdir(), 'signet-keychain-'))
  const file = new FileCustodyBackend(dir)
  const store = new MemoryStore()
  return { dir, file, store, backend: new KeychainCustodyBackend(store, file) }
}

describe('keychain custody backend', () => {
  test('save writes one item and removes the plaintext file', async () => {
    const { file, store, backend } = backendPair()
    const secrets = fixture()
    await file.save(secrets)
    expect(existsSync(file.path)).toBe(true)

    await backend.save(secrets)

    expect(store.items.get(backend.account)).toContain(secrets.genesisDid)
    expect(store.items.get(backend.account)).not.toContain('\n')
    expect(existsSync(file.path)).toBe(false)
    // The item carries the whole document, not just the key material.
    expect(await backend.load()).toEqual(secrets)
  })

  test('load falls back to an existing file before migration', async () => {
    const { file, store, backend } = backendPair()
    const secrets = fixture()
    await file.save(secrets)
    expect(store.items.size).toBe(0)

    expect(await backend.load()).toEqual(secrets)
    // Reading is not migration: the file stays until the next save.
    expect(existsSync(file.path)).toBe(true)
  })

  test('a malformed keychain item fails closed instead of using the file', async () => {
    const { file, store, backend } = backendPair()
    await file.save(fixture())
    store.items.set(backend.account, '{not json')

    await expect(backend.load()).rejects.toThrow(/unreadable or malformed/)
    expect(existsSync(file.path)).toBe(true)
  })

  test('an unverified keychain write leaves the file in place', async () => {
    const { file, store } = backendPair()
    const secrets = fixture()
    await file.save(secrets)
    // A store that accepts writes but keeps nothing - the failure mode the
    // read-back check exists for.
    const dropping: SecretStore = {
      name: 'dropping-keychain',
      read: account => store.read(account),
      write: () => {},
    }
    const backend = new KeychainCustodyBackend(dropping, file)

    await expect(backend.save(secrets)).rejects.toThrow(/could not be verified/)
    expect(existsSync(file.path)).toBe(true)
  })

  test('each state dir gets its own account', () => {
    const a = backendPair()
    const b = backendPair()
    expect(a.backend.account).not.toBe(b.backend.account)
    expect(a.backend.describe()).toContain('memory-keychain')
  })
})

describe('backend selection', () => {
  test('SIGNET_CUSTODY accepts auto and file, and rejects a typo', () => {
    expect(custodyBackendKind('auto')).toBe('auto')
    expect(custodyBackendKind(' FILE ')).toBe('file')
    expect(() => custodyBackendKind('keyring')).toThrow(/invalid SIGNET_CUSTODY/)
  })

  test('SIGNET_CUSTODY=file selects the 0600 file backend', () => {
    const dir = mkdtempSync(join(tmpdir(), 'signet-select-'))
    expect(defaultCustodyBackend(dir)).toBeInstanceOf(FileCustodyBackend)
  })

  test('detection picks the platform tool, and null when it is missing', () => {
    const present = (target: string) => (p: string) => p === target
    expect(
      detectSecretStore({
        platform: 'darwin',
        pathEnv: '/usr/bin',
        isExecutable: present('/usr/bin/security'),
      })?.name,
    ).toBe('macos-keychain')
    expect(
      detectSecretStore({
        platform: 'linux',
        pathEnv: '/usr/bin',
        isExecutable: present('/usr/bin/secret-tool'),
      })?.name,
    ).toBe('libsecret')
    expect(
      detectSecretStore({ platform: 'darwin', pathEnv: '/usr/bin', isExecutable: () => false }),
    ).toBeNull()
    expect(detectSecretStore({ platform: 'win32', isExecutable: () => true })).toBeNull()
  })
})

describe('platform drivers', () => {
  test('libsecret passes the secret on stdin, never in argv', () => {
    const calls: { args: string[]; input?: string }[] = []
    const exec: Exec = (_file, args, input) => {
      calls.push({ args, input })
      return { code: 0, stdout: '', stderr: '' }
    }
    libsecretStore(exec).write('acct', 's3cret')
    expect(calls[0]!.args).not.toContain('s3cret')
    expect(calls[0]!.input).toBe('s3cret')
    expect(calls[0]!.args).toContain('acct')
  })

  test('macOS reads back the item and treats exit 44 as absent', () => {
    const exists: Exec = () => ({ code: 0, stdout: '{"v":1}\n', stderr: '' })
    expect(macosSecretStore(exists).read('acct')).toBe('{"v":1}')
    const missing: Exec = () => ({ code: 44, stdout: '', stderr: 'not found' })
    expect(macosSecretStore(missing).read('acct')).toBeNull()
    const broken: Exec = () => ({ code: 1, stdout: '', stderr: 'keychain locked' })
    expect(() => macosSecretStore(broken).read('acct')).toThrow(/keychain read failed/)
  })
})
