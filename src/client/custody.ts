/**
 * Two-secret custody (SN-100..103).
 *
 * A signet is governed by two secrets: the encryption passphrase and the
 * holder's Ed25519 signing key. Both live client-side only - a conformant
 * store MUST NEVER receive either, and nothing in this module sends them
 * anywhere. Custody is a local-state problem, so the boundary this file
 * defends is the local machine: secrets go into the OS keychain when one is
 * available, else into exactly one `0600` file under the signet state dir
 * (default `~/.signet/`, `SIGNET_HOME` override). They never go into the
 * workspace, a dotfile the harness might commit, or the store.
 *
 * The backend is a narrow interface (`CustodyBackend`). Two implement it:
 * `KeychainCustodyBackend` (one keychain item holding the custody document)
 * and `FileCustodyBackend` (atomic tmp+rename, mode 0600).
 * `defaultCustodyBackend()` also has to pick one:
 *
 *   - SIGNET_CUSTODY=file   always the 0600 file (headless servers, CI)
 *   - SIGNET_CUSTODY=auto   keychain when `detectSecretStore()` finds a tool,
 *                           else the file (the default)
 *
 * The keychain backend reads the file when its item is absent, so an existing
 * file custody is picked up and migrated on the next save. After a verified
 * keychain write it removes the plaintext file: leaving both copies would
 * defeat the point.
 *
 * Export/import (SN-102) moves custody between machines as an encrypted
 * bundle: the secrets JSON is encrypted with a user-supplied export
 * passphrase through the same crypto as signet entries, domain-separated
 * by the KDF namespace `custody/export` (not a signet namespace - it can
 * never collide with real entry encryption). The bundle is safe to put on
 * a flash drive or in a password manager; it is still a secret and is
 * written `0600` by the CLI.
 *
 * SN-103: key loss is total loss. There is deliberately no recovery path.
 */

import { createHash } from 'node:crypto'
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { z } from 'zod'
import { DidKey, RotationAttestation } from '../types/index.ts'
import { decryptEntry, deriveKey, encryptEntry } from './crypto.ts'
import { detectSecretStore, type SecretStore } from './keychain.ts'

/**
 * Secrets for a re-key that is prepared locally but not yet confirmed
 * against the store (SN-104). `signet rekey` saves this record before it
 * publishes the new ciphertext, so a crash after the publish cannot lose
 * the new passphrase or signing key. The active custody fields stay valid
 * until recovery promotes this record, or clears it when the store never
 * changed.
 */
export const PendingRekey = z.object({
  passphrase: z.string().min(1),
  pkcs8: z.string().min(1),
  attestations: z.array(RotationAttestation),
})
export type PendingRekey = z.infer<typeof PendingRekey>

/** What custody protects: both secrets, plus the rotation/auth state. */
export const CustodySecrets = z.object({
  version: z.literal(1),
  /** The signet's immutable root; the namespace is derived from it. */
  genesisDid: DidKey,
  /** Encryption secret (SN-100). */
  passphrase: z.string().min(1),
  /** Active signing key, PKCS8 DER base64 (SN-100). Equals genesis until a rotation lands. */
  pkcs8: z.string().min(1),
  /** Rotation attestations in chain order - presented at /auth/verify. */
  attestations: z.array(RotationAttestation).default([]),
  /** Last verified integrity-manifest seq per namespace (SN-041 anti-rollback). */
  manifestSeqs: z.record(z.string(), z.number().int().nonnegative()).default({}),
  /** Set while a re-key is in flight; cleared once the store is reconciled. */
  pendingRekey: PendingRekey.optional(),
})
export type CustodySecrets = z.infer<typeof CustodySecrets>

/**
 * The custody persistence contract. The keychain and file backends implement
 * this same three-method surface, so a caller never knows which one it holds.
 */
export interface CustodyBackend {
  /** The stored secrets, or null when this machine holds none. */
  load(): Promise<CustodySecrets | null>
  /** Persist secrets atomically, owner-only. */
  save(secrets: CustodySecrets): Promise<void>
  /** Where the secrets live, for messages to the operator. */
  describe(): string
}

/** The signet state dir: $SIGNET_HOME or ~/.signet. */
export function signetHome(): string {
  return process.env.SIGNET_HOME ?? join(homedir(), '.signet')
}

const CUSTODY_FILE = 'custody.json'

/**
 * Parse one custody document. Invalid JSON lands in the same fail-closed
 * refusal as a schema miss - a bare SyntaxError would leak a parse detail,
 * not an instruction.
 */
function parseSecrets(raw: string, where: string): CustodySecrets {
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch {
    json = undefined
  }
  const parsed = CustodySecrets.safeParse(json)
  if (!parsed.success) {
    throw new Error(
      `custody in ${where} is unreadable or malformed; refusing to guess. ` +
        'Restore it with `signet import`.',
    )
  }
  return parsed.data
}

/** `0600` custody file under the state dir - never a committable path. */
export class FileCustodyBackend implements CustodyBackend {
  readonly dir: string
  readonly path: string

  constructor(dir?: string) {
    this.dir = dir ?? signetHome()
    this.path = join(this.dir, CUSTODY_FILE)
  }

  async load(): Promise<CustodySecrets | null> {
    let raw: string
    try {
      raw = readFileSync(this.path, 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
      throw err
    }
    return parseSecrets(raw, this.path)
  }

  async save(secrets: CustodySecrets): Promise<void> {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 })
    // Write-then-rename so a crash never leaves a half-written secrets file.
    // The tmp file's mode is re-asserted before it lands, since writeFile's
    // mode only applies at creation; the rename carries it onto the target.
    const tmp = `${this.path}.tmp`
    writeFileSync(tmp, `${JSON.stringify(secrets, null, 2)}\n`, { mode: 0o600 })
    chmodSync(tmp, 0o600)
    renameSync(tmp, this.path)
  }

  /** Delete the file. Called only after a verified keychain write. */
  remove(): void {
    rmSync(this.path, { force: true })
  }

  describe(): string {
    return `${this.path} (0600)`
  }
}

/**
 * Custody in the OS keychain, one item per state dir (SN-101).
 *
 * The item holds the same JSON document the 0600 file holds, so rotation
 * state and the anti-rollback floors move with the secrets. The account is
 * the hash of the state dir's absolute path: two signet homes on one machine
 * stay separate, and a moved home needs `signet import` (the same as losing
 * any local state).
 *
 * Load falls back to the file when the keychain has no item, so existing file
 * custody keeps working and is migrated on the next save. A present but
 * malformed item fails closed - it is not "absent", and quietly using a file
 * that may be older would hide the damage.
 */
export class KeychainCustodyBackend implements CustodyBackend {
  readonly store: SecretStore
  readonly file: FileCustodyBackend
  /** Keychain account: sha256 of the state dir's absolute path. */
  readonly account: string

  constructor(store: SecretStore, file: FileCustodyBackend) {
    this.store = store
    this.file = file
    this.account = createHash('sha256').update(resolve(file.dir)).digest('hex')
  }

  async load(): Promise<CustodySecrets | null> {
    const raw = this.store.read(this.account)
    if (raw !== null) {
      return parseSecrets(raw, `${this.store.name} item ${this.account.slice(0, 12)}`)
    }
    return this.file.load()
  }

  async save(secrets: CustodySecrets): Promise<void> {
    const json = JSON.stringify(secrets)
    this.store.write(this.account, json)
    // Read back before deleting the plaintext copy: a write the keychain
    // silently dropped would otherwise leave no custody at all.
    if (this.store.read(this.account) !== json) {
      throw new Error(
        `the ${this.store.name} write could not be verified; ` +
          `the custody file at ${this.file.path} was left in place`,
      )
    }
    try {
      this.file.remove()
    } catch (err) {
      throw new Error(
        `custody is in the ${this.store.name}, but the plaintext file ` +
          `${this.file.path} could not be removed: ${(err as Error).message}`,
      )
    }
  }

  describe(): string {
    return `${this.store.name} (account ${this.account.slice(0, 12)})`
  }
}

/**
 * SIGNET_CUSTODY: `auto` (default) uses the OS keychain when one is present,
 * `file` forces the 0600 file. A typo throws rather than silently choosing a
 * weaker store than the operator asked for.
 */
export function custodyBackendKind(raw = process.env.SIGNET_CUSTODY): 'auto' | 'file' {
  const value = (raw ?? 'auto').trim().toLowerCase()
  if (value !== 'auto' && value !== 'file') {
    throw new Error(`invalid SIGNET_CUSTODY ${JSON.stringify(raw)}: expected one of auto, file`)
  }
  return value
}

/** The backend this machine uses: OS keychain when available, else the file. */
export function defaultCustodyBackend(dir?: string): CustodyBackend {
  const file = new FileCustodyBackend(dir)
  if (custodyBackendKind() === 'file') return file
  const store = detectSecretStore()
  return store ? new KeychainCustodyBackend(store, file) : file
}

export async function loadCustody(dir?: string): Promise<CustodySecrets | null> {
  return defaultCustodyBackend(dir).load()
}

export async function saveCustody(secrets: CustodySecrets, dir?: string): Promise<void> {
  await defaultCustodyBackend(dir).save(secrets)
}

// ─── Passphrase generation ──────────────────────────────────────────────

/**
 * 32 characters: a-z without l and o, digits 2-9. Ambiguous glyphs are out
 * because people retype this off a screen. 32 is a power of two, so a random
 * byte maps to an index with no modulo bias and no rejection loop.
 */
export const PASSPHRASE_ALPHABET = 'abcdefghijkmnpqrstuvwxyz23456789'

/** 26 characters over a 32-character alphabet is 26 * 5 = 130 bits. */
export const PASSPHRASE_LENGTH = 26

/**
 * Generate a passphrase from platform randomness. Local only - the caller
 * shows it to the holder once; nothing sends it anywhere (SN-100).
 */
export function generatePassphrase(): string {
  const bytes = new Uint8Array(PASSPHRASE_LENGTH)
  globalThis.crypto.getRandomValues(bytes)
  let out = ''
  for (const b of bytes) out += PASSPHRASE_ALPHABET[b % PASSPHRASE_ALPHABET.length]!
  return out
}

// ─── Export / import (SN-102) ───────────────────────────────────────────

/**
 * KDF domain for export bundles. Deliberately NOT a signet namespace (it
 * fails the SN-012 grammar), so bundle encryption can never collide with or
 * be replayed as signet entry encryption.
 */
const EXPORT_NS = 'custody/export'
const EXPORT_ENTRY_KEY = 'custody/export'

/**
 * The cleartext a bundle protects - the two secrets, the rotation chain, and
 * the SN-041 anti-rollback floors. manifestSeqs must round-trip: without it
 * the destination machine forgets the last verified seq and a replayed old
 * manifest would pass the rollback check.
 */
type BundlePayload = {
  genesisDid: string
  passphrase: string
  pkcs8: string
  attestations: RotationAttestation[]
  manifestSeqs: Record<string, number>
  pendingRekey?: PendingRekey
}

/**
 * Produce an encrypted custody bundle (SN-102): JSON text carrying a single
 * base64 blob - the secrets encrypted with `exportPassphrase` through the
 * same AES-256-GCM scheme as entries, under a domain-separated KDF salt.
 */
export function exportBundle(secrets: CustodySecrets, exportPassphrase: string): string {
  const payload: BundlePayload = {
    genesisDid: secrets.genesisDid,
    passphrase: secrets.passphrase,
    pkcs8: secrets.pkcs8,
    attestations: secrets.attestations,
    manifestSeqs: secrets.manifestSeqs,
    ...(secrets.pendingRekey ? { pendingRekey: secrets.pendingRekey } : {}),
  }
  const key = deriveKey(exportPassphrase, EXPORT_NS)
  const blob = encryptEntry(key, EXPORT_ENTRY_KEY, JSON.stringify(payload))
  return `${JSON.stringify(
    { version: 1, kind: 'signet-custody', kdf: 'scrypt', cipher: 'aes-256-gcm', blob },
    null,
    2,
  )}\n`
}

/**
 * Decrypt a custody bundle back into secrets. Throws on a wrong export
 * passphrase or a malformed/tampered bundle - there is no partial import.
 */
export function importBundle(bundleText: string, exportPassphrase: string): CustodySecrets {
  let outer: { blob?: unknown }
  try {
    outer = JSON.parse(bundleText)
  } catch {
    throw new Error('custody bundle is not valid JSON')
  }
  if (typeof outer?.blob !== 'string') {
    throw new Error('custody bundle has no encrypted blob')
  }
  let payload: BundlePayload
  try {
    const key = deriveKey(exportPassphrase, EXPORT_NS)
    payload = JSON.parse(decryptEntry(key, EXPORT_ENTRY_KEY, outer.blob))
  } catch {
    throw new Error('custody bundle did not decrypt - wrong export passphrase or tampered file')
  }
  const parsed = CustodySecrets.safeParse({ version: 1, ...payload })
  if (!parsed.success) throw new Error('custody bundle decrypted but is malformed')
  return parsed.data
}
