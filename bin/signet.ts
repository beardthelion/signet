#!/usr/bin/env bun

/**
 * signet CLI - manage and sync a Signet: a DID-rooted, end-to-end
 * encrypted envelope of an agent's working state.
 *
 * Usage:
 *   signet init [--force]       create custody (genesis DID + passphrase) and publish
 *   signet push <dir>           encrypt + upload changed entries from <dir>
 *   signet pull <dir>           verify + download + decrypt into <dir>
 *   signet session handoff [id] [--query q] [--steps a-b] [--budget n]
 *                               emit a bounded handoff pack to stdout
 *   signet learn <file>         distill session content into memory/ entries (U7)
 *   signet export <file>        write an encrypted custody bundle (SN-102)
 *   signet import <file>        restore custody from a bundle [--force]
 *   signet rotate               rotate the signing key (SN-050)
 *   signet rekey                re-encrypt all state under a new passphrase and rotate the signing key (SN-104)
 *   signet serve                run the store (lazy import)
 *   signet mcp                  run the stdio MCP server (lazy import)
 *
 * Env:
 *   SIGNET_URL              default http://localhost:8080
 *   SIGNET_HOME             state dir, default ~/.signet (custody lives here)
 *   SIGNET_CUSTODY          auto (default: OS keychain, else file) | file
 *   SIGNET_PASSPHRASE       encryption passphrase (falls back to custody)
 *   SIGNET_SCAN             block (default) | warn | off - pre-encryption scan
 *   SIGNET_RECLAIM_RETRY_MS server purge-retry interval, default 60000 (0 disables)
 *   SIGNET_EXPORT_PASSPHRASE  export-bundle passphrase (else prompted)
 *
 * Trust boundary: secrets (passphrase, Ed25519 key) only ever live in the OS
 * keychain, the 0600 custody file under SIGNET_HOME, or this process's
 * memory. The store receives ciphertext only (SN-100/SN-034). Key loss is total loss
 * (SN-103) - there is no recovery path, and init says so.
 */

import { chmodSync, renameSync } from 'node:fs'
import { readdir, readFile, stat, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { type RekeyResult, SignetClient } from '../src/client/client.ts'
import {
  type CustodySecrets,
  defaultCustodyBackend,
  exportBundle,
  generatePassphrase,
  importBundle,
  loadCustody,
  saveCustody,
} from '../src/client/custody.ts'
import { generateIdentity, namespaceFor } from '../src/client/identity.ts'
import { writePlaintextFiles } from '../src/client/owner_files.ts'
import { scanModeFromEnv } from '../src/client/secretscan.ts'
import { clientFromCustody, persistManifestSeq } from '../src/client/session.ts'
import { handoffPack, parseHandoffArgs } from '../src/client/session_handoff.ts'
import {
  hydrateSession,
  isMirroredSessionFile,
  mirrorSession,
} from '../src/client/session_mirror.ts'
import { captureSession } from '../src/learn/capture.ts'
import { DEFAULT_URL } from '../src/types/defaults.ts'
import { SECTIONS } from '../src/types/index.ts'

const SECTION_SET: ReadonlySet<string> = new Set(SECTIONS)

// ─── Local filesystem helpers ───────────────────────────────────────────

/** Yield every regular file under dir, as posix-style relative paths. */
async function* walk(dir: string, prefix = ''): AsyncGenerator<string> {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name
    if (e.isDirectory()) yield* walk(join(dir, e.name), rel)
    else if (e.isFile()) yield rel
  }
}

/**
 * Map a signet directory into entry key -> plaintext. Only files under a
 * spec section (memory/, config/, sessions/, grants/, identity/) become
 * entries; anything else is reported and skipped, not silently uploaded.
 */
async function readSignetDir(dir: string): Promise<Record<string, string>> {
  const wanted: string[] = []
  const skipped: string[] = []
  for await (const rel of walk(dir)) {
    if (!SECTION_SET.has(rel.split('/')[0]!)) skipped.push(rel)
    else wanted.push(rel)
  }
  const entries: Record<string, string> = {}
  const CHUNK = 8
  for (let i = 0; i < wanted.length; i += CHUNK) {
    const batch = wanted.slice(i, i + CHUNK)
    const contents = await Promise.all(
      batch.map(rel => readFile(join(dir, ...rel.split('/')), 'utf8')),
    )
    for (let j = 0; j < batch.length; j++) entries[batch[j]!] = contents[j]!
  }
  if (skipped.length) {
    console.error(`note: skipped non-section files: ${skipped.join(', ')}`)
  }
  return entries
}

// ─── Custody + client wiring ────────────────────────────────────────────

async function makeClient(): Promise<{ client: SignetClient; secrets: CustodySecrets }> {
  const wired = await clientFromCustody({
    // An interrupted re-key is resolved when custody is loaded; keep its
    // notice off stdout so machine-readable commands stay parseable.
    onNotice: message => console.error(message),
  })
  if (!wired) {
    throw new Error('no custody found - run `signet init` or `signet import` first')
  }
  return wired
}

/** Persist the manifest seq the client just verified/published (SN-041). */
async function recordSeq(client: SignetClient, secrets: CustodySecrets): Promise<void> {
  await persistManifestSeq(client, secrets)
}

/** The export passphrase: env first, a hidden prompt second. */
async function exportPassphrase(confirm: boolean): Promise<string> {
  const env = process.env.SIGNET_EXPORT_PASSPHRASE
  if (env) return env
  const first = await promptSecret('export passphrase: ')
  if (!confirm || !first) return first
  const second = await promptSecret('confirm export passphrase: ')
  if (first !== second) throw new Error('export passphrases do not match')
  return first
}

/** Read a secret from the TTY without echoing it. */
function promptSecret(question: string): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error('no TTY to prompt on - set SIGNET_EXPORT_PASSPHRASE instead'))
      return
    }
    const rl = createInterface({ input: process.stdin, terminal: true })
    const hidden = rl as unknown as { _writeToOutput: (s: string) => void }
    process.stdout.write(question)
    hidden._writeToOutput = () => {}
    rl.question('', answer => {
      rl.close()
      process.stdout.write('\n')
      resolve(answer)
    })
  })
}

// ─── Subcommands ────────────────────────────────────────────────────────

async function cmdInit(force: boolean): Promise<void> {
  const backend = defaultCustodyBackend()
  const existing = await backend.load()
  if (existing && !force) {
    throw new Error(
      `custody already exists at ${backend.describe()} (genesis ${existing.genesisDid}). ` +
        'Refusing to overwrite - a new genesis DID is a new signet. Use --force only if you mean it.',
    )
  }
  const identity = generateIdentity()
  // A blank/whitespace SIGNET_PASSPHRASE is unset, not a passphrase: ''
  // fails custody's min(1) and would derive keys from an empty secret.
  const envPassphrase = process.env.SIGNET_PASSPHRASE
  const fromEnv = envPassphrase !== undefined && envPassphrase.trim() !== ''
  const passphrase = fromEnv ? envPassphrase : generatePassphrase()
  const secrets: CustodySecrets = {
    version: 1,
    genesisDid: identity.did,
    passphrase,
    pkcs8: identity.pkcs8.toString('base64'),
    attestations: [],
    manifestSeqs: {},
  }
  // Custody first: the secrets exist on disk before any network call, so a
  // failed publish can never strand an in-memory-only key.
  await backend.save(secrets)

  const client = new SignetClient({
    url: process.env.SIGNET_URL ?? DEFAULT_URL,
    identity,
    passphrase,
  })
  try {
    await client.init()
    console.log(`published signet to ${process.env.SIGNET_URL ?? DEFAULT_URL}`)
    // Record the first manifest seq so the next `signet push` has the right
    // expected base for its conflict guard.
    secrets.manifestSeqs[client.namespace] = client.manifestSeq
    await saveCustody(secrets)
  } catch (err) {
    if (client.manifestSeq > 0) {
      console.error(
        `warning: the initial publish succeeded, but saving its manifest seq in custody failed: ${(err as Error).message}\n` +
          'Run `signet pull <dir>` to record the current seq before pushing.',
      )
    } else {
      console.error(
        `warning: custody is saved but the initial publish failed: ${(err as Error).message}\n` +
          'A later `signet push` will publish it.',
      )
    }
  }
  console.log(`genesis DID: ${identity.did}`)
  console.log(`namespace:   ${namespaceFor(identity.did)}`)
  console.log(`custody:     ${backend.describe()}`)
  if (!fromEnv) {
    console.log(`passphrase (shown once - back it up now):\n\n  ${passphrase}\n`)
  }
  console.log('Key loss is total loss (SN-103): there is no recovery path.')
}

async function cmdPush(dir: string): Promise<void> {
  const { client, secrets } = await makeClient()
  const entries = await readSignetDir(dir)
  // Refuse to overwrite a newer remote state this machine has not seen. A
  // conflict leaves the store and the local seq floor untouched.
  const expectedSeq = secrets.manifestSeqs[client.namespace] ?? 0
  const r = await client.push(entries, {
    expectedSeq,
    onOverwrite: keys => {
      console.error(
        `warning: this push replaces the value of ${keys.length} existing ` +
          `key${keys.length === 1 ? '' : 's'}: ${keys.join(', ')}`,
      )
    },
  })
  await recordSeq(client, secrets)
  console.log(
    `pushed ${r.namespace}: ${r.uploaded.length} uploaded, ${r.unchanged.length} unchanged -> manifest seq ${r.seq}`,
  )
  if (r.reclaimPending) {
    console.error(
      'warning: old ciphertext is still in the store; the server recorded the failure and will retry the purge',
    )
  }
}

async function cmdPull(dir: string): Promise<void> {
  const { client, secrets } = await makeClient()
  const r = await client.pull()
  // Decrypted state is plaintext: write it owner-only (0600 in 0700 dirs)
  // and refuse a shared target directory.
  await writePlaintextFiles(dir, r.entries)
  await recordSeq(client, secrets)
  console.log(
    `pulled ${r.namespace} seq ${r.seq}: ${Object.keys(r.entries).length} entries -> ${dir}`,
  )
}

async function cmdLearn(file: string): Promise<void> {
  const { client, secrets } = await makeClient()
  const text = await readFile(file, 'utf8')
  const r = await captureSession(client, text, { harness: 'cli' })
  await recordSeq(client, secrets)
  console.log(
    `learned in ${client.namespace}: ${r.uploaded.length} captured, ` +
      `${r.unchanged.length} unchanged, ${r.blocked.length} blocked by the secret scan`,
  )
  for (const b of r.blocked) console.error(`  blocked ${b.key}: ${b.rules.join(', ')}`)
}

async function cmdExport(file: string): Promise<void> {
  const secrets = await loadCustody()
  if (!secrets) throw new Error('no custody found - nothing to export')
  const pass = await exportPassphrase(true)
  // Same discipline as the custody file: write a 0600 tmp, re-assert the
  // mode, then rename so a crash never leaves a half-written or
  // briefly-world-readable secrets bundle.
  const tmp = `${file}.tmp`
  await writeFile(tmp, exportBundle(secrets, pass), { mode: 0o600 })
  chmodSync(tmp, 0o600)
  renameSync(tmp, file)
  console.log(`wrote encrypted custody bundle to ${file}`)
}

async function cmdImport(file: string, force: boolean): Promise<void> {
  const backend = defaultCustodyBackend()
  if ((await backend.load()) && !force) {
    throw new Error(`custody already exists at ${backend.describe()} - use --force to replace it`)
  }
  const pass = await exportPassphrase(false)
  const secrets = importBundle(await readFile(file, 'utf8'), pass)
  await backend.save(secrets)
  console.log(`restored custody for ${secrets.genesisDid} -> ${backend.describe()}`)
}

async function cmdRotate(): Promise<void> {
  const { client, secrets } = await makeClient()
  const { attestation, successor, chain } = await client.rotate()
  // The successor becomes the active key; the extended chain is what later
  // /auth/verify calls present (SN-050/052).
  secrets.pkcs8 = successor.pkcs8.toString('base64')
  secrets.attestations = chain
  secrets.manifestSeqs[client.namespace] = client.manifestSeq
  await saveCustody(secrets)
  console.log(`rotated signing key: ${attestation.newDid} (rotation seq ${attestation.seq})`)
  console.log(`namespace unchanged: ${client.namespace}`)
}

/**
 * Re-key after a leaked passphrase (SN-104): re-encrypt every entry under a
 * fresh generated passphrase, rotate the signing key, and save the new
 * secrets in custody. A stale SIGNET_PASSPHRASE is refused because it would
 * shadow the newly saved custody passphrase on the next command.
 */
async function cmdRekey(): Promise<void> {
  if ((process.env.SIGNET_PASSPHRASE ?? '').trim() !== '') {
    throw new Error(
      'SIGNET_PASSPHRASE is set and would shadow the new custody passphrase; unset it before `signet rekey`',
    )
  }
  const { client, secrets } = await makeClient()
  const passphrase = generatePassphrase()
  const plan = client.prepareRekey(passphrase)
  // Phase 1: write the pending re-key into custody before anything is
  // uploaded. If this save fails, the store still holds the old state and
  // nothing changed. If the process stops after the publish, the next
  // command finds the pending record and completes or discards it (SN-104).
  await saveCustody({
    ...secrets,
    pendingRekey: {
      passphrase: plan.passphrase,
      pkcs8: plan.successor.pkcs8.toString('base64'),
      attestations: plan.chain,
    },
  })
  let r: RekeyResult
  try {
    r = await client.rekey(passphrase, plan)
  } catch (err) {
    throw new Error(
      `re-key did not finish: ${(err as Error).message}. ` +
        'The pending re-key is saved in custody; run any signet command online to finish or discard it.',
    )
  }
  const updated: CustodySecrets = {
    ...secrets,
    passphrase: r.passphrase,
    pkcs8: r.successor.pkcs8.toString('base64'),
    attestations: r.chain,
    manifestSeqs: { ...secrets.manifestSeqs, [client.namespace]: r.seq },
  }
  try {
    await saveCustody(updated)
  } catch (err) {
    // The pending record saved in phase 1 already holds the new passphrase,
    // signing key, and chain, so the next command can still finish the
    // re-key. Keep the message free of secrets.
    console.error(
      'warning: the re-key is published, but the local custody update failed; ' +
        'the pending re-key is still saved in custody and the next command will finish it.',
    )
    throw new Error(`custody save failed after re-key: ${(err as Error).message}`)
  }
  const n = r.rekeyed.length
  console.log(
    `re-keyed ${client.namespace}: re-encrypted ${n} entr${n === 1 ? 'y' : 'ies'} -> manifest seq ${r.seq}`,
  )
  console.log(`rotated signing key: ${r.attestation.newDid} (rotation seq ${r.attestation.seq})`)
  if (!r.chainPublished) {
    console.log('note: the new signing key will be published on the next network request')
  }
  for (const s of r.skipped) {
    console.error(`warning: server skipped ${s.key} (${s.reason}); it is not in the new manifest`)
  }
  if (r.erasure === 'retains') {
    console.error(
      'warning: this store keeps deleted blobs; the old ciphertext may still be in the store',
    )
  }
  if (r.reclaimPending) {
    console.error(
      'warning: old ciphertext is still in the store; the server recorded the failure and will retry the purge',
    )
  }
  console.log(`new passphrase (shown once - back it up now):\n\n  ${r.passphrase}\n`)
  console.log(
    'The old passphrase no longer decrypts the signet. Re-export now (`signet export <file>`) so backups and other devices carry the new secrets.',
  )
}

/**
 * Mirror a foreign-harness transcript (SN-023 transcript.json member): the
 * vendor export verbatim as one member, plus a synthesized session.json
 * descriptor so the archive is lossless rather than converted. `<path>`
 * is one .json file or a directory to sweep; the session id becomes
 * `<source>-<file basename>`. A transcript the credential scan flags is
 * reported and skipped, never partially mirrored.
 */
async function cmdSessionImport(path: string, source = 'devin'): Promise<void> {
  const { client, secrets } = await makeClient()
  const pathStat = await stat(path)
  const targets = pathStat.isDirectory()
    ? (await readdir(path))
        .filter(n => n.endsWith('.json'))
        .sort()
        .map(n => join(path, n))
    : [path]
  if (targets.length === 0) {
    console.log(`no .json transcripts under ${path}`)
    return
  }
  let mirrored = 0
  let unchanged = 0
  const refused: string[] = []
  const failed: string[] = []
  for (const file of targets) {
    const base = file
      .split('/')
      .pop()!
      .replace(/\.json$/, '')
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
    if (!base) {
      failed.push(`${file} (no usable session id from the filename)`)
      continue
    }
    const id = `${source}-${base}`
    const files = {
      'session.json': `${JSON.stringify({
        schema_version: 1,
        session_id: id,
        source,
        storage_format: 'foreign_transcript_v1',
      })}\n`,
      'transcript.json': await readFile(file, 'utf8'),
    }
    try {
      const r = await mirrorSession(client, id, files, { scan: scanModeFromEnv() })
      if (r.uploaded.length > 0) mirrored++
      else unchanged++
      if (r.tombstoned.length) {
        console.error(`warning: ${id} has tombstoned chunks (re-read before re-adding)`)
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      if (/secret|credential/i.test(msg)) refused.push(id)
      else failed.push(`${id}: ${msg.slice(0, 120)}`)
    }
    await recordSeq(client, secrets)
  }
  console.log(
    `imported ${mirrored} session mirror(s), ${unchanged} already mirrored` +
      (refused.length ? `, ${refused.length} refused by the credential scan` : '') +
      (failed.length ? `, ${failed.length} failed` : ''),
  )
  for (const id of refused) console.error(`refused (credential-shaped content): ${id}`)
  for (const f of failed) console.error(`failed: ${f}`)
}

/**
 * Emit a session handoff pack to stdout - the same selector core the MCP
 * signet_session_handoff tool serves, so identical args produce identical
 * bytes. Pack text goes to stdout; scan diagnostics go to stderr.
 */
async function cmdSessionHandoff(args: string[]): Promise<void> {
  const handoffArgs = parseHandoffArgs(args)
  const { client, secrets } = await makeClient()
  const { text, findings } = await handoffPack(client, handoffArgs)
  await recordSeq(client, secrets)
  if (findings.length > 0) {
    console.error(
      `warning: ${findings.length} credential-shaped finding(s) in the emitted pack (labeled in the pack body)`,
    )
  }
  process.stdout.write(`${text}\n`)
}

async function cmdSession(
  sub: string | undefined,
  id: string | undefined,
  dir: string | undefined,
  source?: string,
): Promise<void> {
  if (sub === 'import') {
    if (!id) usage()
    await cmdSessionImport(id, source)
    return
  }
  if ((sub !== 'push' && sub !== 'pull') || !id || !dir) usage()
  const { client, secrets } = await makeClient()
  if (sub === 'push') {
    const files: Record<string, string> = {}
    const skipped: string[] = []
    for (const e of await readdir(dir, { withFileTypes: true })) {
      if (!e.isFile() || !isMirroredSessionFile(e.name)) {
        skipped.push(e.name)
        continue
      }
      files[e.name] = await readFile(join(dir, e.name), 'utf8')
    }
    if (skipped.length) {
      console.error(`note: skipped non-mirrored members: ${skipped.join(', ')}`)
    }
    const r = await mirrorSession(client, id, files, { scan: scanModeFromEnv() })
    await recordSeq(client, secrets)
    console.log(
      `mirrored session ${id}: ${r.uploaded.length} uploaded, ` +
        `${r.unchanged.length} unchanged, ${r.deleted.length} deleted`,
    )
    if (r.tombstoned.length) {
      console.error(`warning: tombstoned (re-read before re-adding): ${r.tombstoned.join(', ')}`)
    }
    return
  }
  const files = await hydrateSession(client, id)
  if (!files) {
    console.log(`no mirror for session ${id}`)
    return
  }
  await writePlaintextFiles(dir, files)
  await recordSeq(client, secrets)
  console.log(`hydrated session ${id}: ${Object.keys(files).length} files -> ${dir}`)
}

// ─── Dispatch ───────────────────────────────────────────────────────────

const argv = process.argv.slice(2)
const force = argv.includes('--force')
const [cmd, a, b, c, d] = argv.filter(x => x !== '--force')

try {
  switch (cmd) {
    case 'init':
      await cmdInit(force)
      break
    case 'push':
      if (!a) usage()
      await cmdPush(a!)
      break
    case 'pull':
      if (!a) usage()
      await cmdPull(a!)
      break
    case 'session': {
      if (a === 'handoff') {
        await cmdSessionHandoff(argv.slice(2).filter(x => x !== '--force'))
        break
      }
      await cmdSession(a, b, c, d)
      break
    }
    case 'learn':
      if (!a) usage()
      await cmdLearn(a!)
      break
    case 'export':
      if (!a) usage()
      await cmdExport(a!)
      break
    case 'import':
      if (!a) usage()
      await cmdImport(a!, force)
      break
    case 'rotate':
      await cmdRotate()
      break
    case 'rekey':
      await cmdRekey()
      break
    case 'serve':
      // Lazy: the store is a separate unit and may not exist in every build.
      await import('../src/server/index.ts')
      break
    case 'mcp': {
      // Lazy, and resolved through a URL so type-checking does not require
      // the MCP server to exist yet - it is invoked-only.
      const mcpUrl = new URL('../src/mcp/server.ts', import.meta.url).href
      await (await import(mcpUrl)).main()
      break
    }
    default:
      usage()
  }
} catch (err) {
  console.error(`error: ${(err as Error).message}`)
  process.exit(1)
}

function usage(): never {
  console.log(
    'usage:\n' +
      '  signet init [--force]    create custody (genesis DID + passphrase) and publish\n' +
      '  signet push <dir>        encrypt + upload changed entries from <dir>\n' +
      '  signet pull <dir>        verify + download + decrypt into <dir>\n' +
      '  signet session push <id> <dir>   mirror a session dir as chunked entries\n' +
      '  signet session pull <id> <dir>   reassemble a mirrored session into <dir>\n' +
      '  signet session handoff [id] [--query q] [--steps a-b] [--budget n]\n' +
      '                               emit a bounded handoff pack to stdout\n' +
      '  signet session import <path> [source]   mirror foreign transcript(s) (file or dir)\n' +
      '  signet learn <file>      distill session content into memory/ entries\n' +
      '  signet export <file>     write an encrypted custody bundle\n' +
      '  signet import <file>     restore custody from a bundle [--force]\n' +
      '  signet rotate            rotate the signing key\n' +
      '  signet rekey             re-encrypt all state under a new passphrase and rotate the signing key\n' +
      '  signet serve             run the signet store\n' +
      '  signet mcp               run the stdio MCP server',
  )
  process.exit(1)
}
