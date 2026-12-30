/**
 * SignetClient - the zero-knowledge sync client (SPEC §7).
 *
 * Wraps the crypto, the identity, and the HTTP contract so callers (the CLI,
 * the MCP adapter, a harness) work in plaintext and never touch ciphertext
 * or the wire format. Encryption and signing happen in-process with keys
 * from the custody store; the passphrase and private key never leave this
 * machine. Everything the server can see stays inside the SN-034 metadata
 * boundary: entry keys, ciphertext, sizes/hashes, the signed integrity
 * manifest, and rotation attestations.
 *
 * The wire protocol (SPEC §7.1):
 *   POST /auth/challenge            → {nonce, expiresAt}
 *   POST /auth/verify {did, nonce, sig, attestations?} → {token, expiresAt}
 *     (sig is Ed25519 over the UTF-8 bytes of "signet-auth:" + nonce)
 *   GET  /signet/<ns>             → manifest view (entry metadata)
 *   GET  /signet/<ns>?view=hashes → {entryKey: sha256-hash} for delta sync
 *   GET  /signet/<ns>?view=integrity → the signed identity/manifest.json blob
 *   GET  /signet/<ns>/<entryKey>  → one ciphertext blob
 *   PUT  /signet/<ns>             → {base, entries} delta upsert
 *
 * Integrity (SN-040/041): the client writes `identity/manifest.json`, a
 * signed {seq, specVersion, genesisDid, entries} document mapping each entry
 * key to its ciphertext hash (the manifest's own key is excluded - a
 * self-referential hash cannot exist). On pull the client verifies the
 * signature against the currently authorized DID and fails closed on a
 * tampered, unsigned, or rolled-back manifest; on push it refuses to build
 * on top of a manifest that fails those checks.
 *
 * The boundary is deliberately thin: `fetch` is injectable so tests can
 * stand up the wire contract in-process.
 */

import {
  EntryKey,
  Grant,
  isDeniedConfigKey,
  isKeySegment,
  Manifest,
  type ManifestEntry,
  type RotationAttestation,
  type Section,
  SignedManifest,
} from '../types/index.ts'
import { ciphertextHash, decryptEntry, deriveKey, encryptEntry } from './crypto.ts'
import {
  AUTH_PREIMAGE_PREFIX,
  attestationHash,
  buildRotationAttestation,
  canonicalJson,
  GENESIS_PREV_HASH,
  generateIdentity,
  type Identity,
  namespaceFor,
  sha256Hex,
  signMessage,
  verifyDidSignature,
} from './identity.ts'
import { enforce, type Finding, type ScanMode } from './secretscan.ts'

const SPEC_VERSION = 'signet-spec/0.1'

/** Upper bound on deletion tombstones retained in the manifest (SN-084). */
const TOMBSTONE_CAP = 512

/** The entry carrying the signed integrity manifest (SN-040). */
export const MANIFEST_ENTRY_KEY = 'identity/manifest.json'

/** did.json payload - the same shape scripts/gen-vectors.ts emits. */
export function didDocument(did: string): string {
  return `${JSON.stringify({ did, method: 'did:key' })}\n`
}

/**
 * The manifest hash a PUT's `base` refers to: `sha256:` hex over the sorted
 * `key\thash` lines of the entry-hash map. Both sides compute it from the
 * bare ?view=hashes map, so the wire never needs a second digest field.
 * Reimplemented here rather than imported from src/server - the client is
 * the other side of the trust boundary and does not depend on server modules.
 */
export function manifestHash(entryHashes: Record<string, string>): string {
  const lines = Object.keys(entryHashes)
    .sort()
    .map(k => `${k}\t${entryHashes[k]}`)
    .join('\n')
  return `sha256:${sha256Hex(lines)}`
}

/** A session chunk's entry key: `sessions/<id>/<zero-padded seq>` (SN-022). */
export function sessionEntryKey(id: string, seq: number): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id)) {
    throw new Error(`invalid session id: ${JSON.stringify(id)}`)
  }
  if (!Number.isInteger(seq) || seq < 1) throw new Error(`invalid session seq: ${seq}`)
  return `sessions/${id}/${String(seq).padStart(6, '0')}`
}

export type SignetClientOptions = {
  /** Base URL, e.g. http://localhost:8080 (no trailing slash needed). */
  url: string
  /** Active signing identity. Equals genesis until a rotation lands. */
  identity: Identity
  /** The signet's immutable root DID. Defaults to identity.did. */
  genesisDid?: string
  /** Rotation chain to present at /auth/verify (post-rotation auth). */
  attestations?: RotationAttestation[]
  /** Passphrase the entry key is derived from. Never sent to the server. */
  passphrase: string
  /** Secret-scan policy before encryption. Default `block` (SN-110). */
  scanMode?: ScanMode
  onScanWarning?: (findings: Finding[]) => void
  /** Per-request budget in ms. Default 120s. */
  timeoutMs?: number
  /**
   * Max retries on a 429 before the error surfaces. Default 100; tests set
   * small values to exercise exhaustion without waiting out real windows.
   */
  rateLimitRetries?: number
  /** Last verified manifest seq, e.g. from custody (SN-041 anti-rollback). */
  lastSeq?: number
  /** Injectable fetch - the wire boundary, mocked in tests. */
  fetchFn?: typeof fetch
}

export type PullResult = {
  namespace: string
  /** The verified manifest seq (0 when the signet does not exist yet). */
  seq: number
  /** entryKey -> decrypted plaintext. */
  entries: Record<string, string>
}

export type PushResult = {
  namespace: string
  /** The manifest seq this push published (unchanged when it was a no-op). */
  seq: number
  uploaded: string[]
  unchanged: string[]
  deleted: string[]
  /**
   * Existing keys whose stored plaintext differs from the value this push
   * replaced it with. New keys, unchanged values, and deletions are not
   * listed.
   */
  overwritten: string[]
  /**
   * Writes skipped because a deletion tombstone recorded after this push's
   * intent-base outranks them (SN-084). Re-read and re-add to override.
   */
  tombstoned: string[]
  /**
   * True when the store reported that a purge of superseded ciphertext is
   * still pending (it will retry on its own). Absent on a no-change push,
   * which sends no request to the store.
   */
  reclaimPending?: boolean
}

export type RekeyResult = {
  namespace: string
  /** The new passphrase. Save it in custody before anything else. */
  passphrase: string
  /** The new active signing identity. */
  successor: Identity
  /** The rotation attestation signed by the previous signing key. */
  attestation: RotationAttestation
  /** The full rotation chain, to present at /auth/verify. */
  chain: RotationAttestation[]
  /** The manifest seq this re-key published. */
  seq: number
  /**
   * The store's delete behavior, as the re-key publish reported it.
   * `retains` means superseded ciphertext can stay in the store.
   */
  erasure: 'erases' | 'retains'
  /**
   * True when the store has not finished purging superseded ciphertext yet.
   * It records the failure and retries the purge on its own.
   */
  reclaimPending: boolean
  /** Entry keys re-encrypted under the new key (includes the attestation). */
  rekeyed: string[]
  /** Entries the store refused; they are not named in the new manifest. */
  skipped: { key: string; reason: string }[]
  /** False when the server has not yet stored the new rotation chain. */
  chainPublished: boolean
}

/** A prepared re-key: the successor key, its attestation, and the chain. */
export type RekeyPlan = {
  passphrase: string
  successor: Identity
  attestation: RotationAttestation
  chain: RotationAttestation[]
}

/** A refusal from the server, carrying its error code and details verbatim. */
export class SignetHttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message)
    this.name = 'SignetHttpError'
  }
}

/** The integrity manifest failed verification or rollback checks (SN-041). */
export class SignetIntegrityError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SignetIntegrityError'
  }
}

/** A write was refused by a grant or config rule (SN-061/062/070). */
export class SignetPolicyError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SignetPolicyError'
  }
}

/** The store moved to a different manifest seq before this push could write. */
export class SignetConflictError extends Error {
  constructor(
    readonly namespace: string,
    readonly expectedSeq: number,
    readonly remoteSeq: number,
  ) {
    super(
      `signet: push conflict for ${namespace}: this push expected manifest seq ${expectedSeq}, ` +
        `but the store is at seq ${remoteSeq}. Another writer committed first; nothing was uploaded. ` +
        'Pull the newer state into a separate directory, merge it, then push again.',
    )
    this.name = 'SignetConflictError'
  }
}

/** A blob did not decrypt with this client's key or hash-check failed. */
export class SignetDecryptError extends Error {
  constructor(
    readonly entryKey: string,
    readonly reason: string,
  ) {
    super(`signet: could not decrypt "${entryKey}": ${reason}`)
    this.name = 'SignetDecryptError'
  }
}

/** The server refused some entries of a push (SN-081: skipped, not dropped). */
export class SignetSkippedError extends Error {
  constructor(
    readonly skipped: { key: string; reason: string }[],
    readonly accepted: string[],
  ) {
    super(
      `signet: server refused ${skipped.length} entr${skipped.length === 1 ? 'y' : 'ies'}: ` +
        skipped.map(s => `${s.key} (${s.reason})`).join(', ') +
        (accepted.length ? `. ${accepted.length} other entries were stored` : ''),
    )
    this.name = 'SignetSkippedError'
  }
}

/** A batched read asked for a key the verified manifest does not name. */
export class SignetEntryMissing extends Error {
  constructor(
    readonly entryKey: string,
    /** Every missing key from the same request, first included. */
    readonly missingKeys: string[] = [entryKey],
  ) {
    super(`signet: the verified manifest does not name "${entryKey}"`)
    this.name = 'SignetEntryMissing'
  }
}

/** The server accepted the connection and then did not answer in time. */
export class SignetTimeoutError extends Error {
  constructor(
    readonly operation: string,
    readonly timeoutMs: number,
  ) {
    super(`signet: ${operation} got no answer within ${timeoutMs}ms`)
    this.name = 'SignetTimeoutError'
  }
}

/**
 * The client-side grant/config policy (SN-061/062/070). Returns the refusal
 * text, or null when the key is allowed through the direct push path.
 */
function pushPolicyRefusal(key: string, action: 'write' | 'delete'): string | null {
  const section = key.split('/')[0]
  if (section === 'grants') {
    return `signet: refusing to ${action} "${key}": grants are records written only through recordGrant and are never applied automatically (SN-061/SN-062)`
  }
  if (action === 'write' && section === 'config' && isDeniedConfigKey(key)) {
    return `signet: refusing to write "${key}": permission-affecting keys match the SN-070 denylist and must not be stored under config/`
  }
  return null
}

const DEFAULT_TIMEOUT_MS = 120_000

/**
 * 429 retry policy: a token bucket at the spec default (240/min) grants one
 * token every 250ms, so even a saturated bucket yields to a patient caller.
 * A hundred-attempt ceiling paces a bulk import through a few refill
 * windows; the per-wait cap keeps a hostile Retry-After from parking the
 * process for hours.
 */
const RATE_LIMIT_MAX_RETRIES = 100
const RATE_LIMIT_MAX_WAIT_MS = 30_000
const RATE_LIMIT_JITTER = 0.25

function sleep(ms: number): Promise<void> {
  return new Promise(r => setTimeout(r, ms))
}

/** One answered request: the status line plus the body, already read. */
type Answer = { ok: boolean; status: number; statusText: string; raw: string }

type VerifiedManifest = {
  seq: number
  canonical: string
  signed: SignedManifest
  /** The decrypted manifest entry - signet state, exposed on pull. */
  plaintext: string
}

export class SignetClient {
  private readonly url: string
  /** Active signing identity - replaced by rekey(). */
  private identity: Identity
  private readonly genesisDid: string
  /** Rotation chain - replaced by rekey(). */
  private attestations: RotationAttestation[]
  private readonly scanMode: ScanMode
  private readonly onScanWarning?: (findings: Finding[]) => void
  private readonly timeoutMs: number
  private readonly rateLimitRetries: number
  private readonly fetchFn: typeof fetch
  /** Derived from the passphrase; replaced by rekey() (SN-031/104). */
  private encKey: Buffer
  private token: { value: string; expiresAt: number } | null = null
  /** In-flight challenge/verify, so parallel requests share one auth round. */
  private authInflight: Promise<void> | null = null
  /** SN-041 state: last verified seq and the manifest bytes it belonged to. */
  private lastSeq: number
  private lastManifestCanonical: string | null = null

  constructor(opts: SignetClientOptions) {
    this.url = opts.url.replace(/\/$/, '')
    this.identity = opts.identity
    this.genesisDid = opts.genesisDid ?? opts.identity.did
    this.attestations = opts.attestations ?? []
    this.scanMode = opts.scanMode ?? 'block'
    this.onScanWarning = opts.onScanWarning
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.rateLimitRetries = opts.rateLimitRetries ?? RATE_LIMIT_MAX_RETRIES
    this.fetchFn = opts.fetchFn ?? fetch
    this.lastSeq = opts.lastSeq ?? 0
    this.encKey = deriveKey(opts.passphrase, this.namespace)
  }

  /** The signet namespace - bound to the genesis DID forever (SN-010/053). */
  get namespace(): string {
    return namespaceFor(this.genesisDid)
  }

  /** The seq of the last manifest this client verified or published. */
  get manifestSeq(): number {
    return this.lastSeq
  }

  /**
   * The one DID allowed to have signed an integrity manifest: the genesis DID
   * while no rotation chain is present, else the chain's terminal DID. This
   * matches wire auth (SN-052): every earlier key, including the genesis key,
   * loses authority at rotation, so a rotated-out key cannot sign a manifest
   * this client accepts (SN-041).
   */
  private authorizedDid(): string {
    const last = this.attestations[this.attestations.length - 1]
    return last ? last.newDid : this.genesisDid
  }

  // ─── Transport ────────────────────────────────────────────────────────

  /**
   * Challenge/response auth (SN-090): a fresh nonce, signed by the active
   * key, exchanged for a bearer. The rotation chain rides along whenever the
   * active key is a successor, so the server can re-root authorization at
   * the genesis DID (SN-052).
   */
  private authenticate(): Promise<void> {
    this.authInflight ??= this.doAuthenticate().finally(() => {
      this.authInflight = null
    })
    return this.authInflight
  }

  private async doAuthenticate(): Promise<void> {
    const challenge = await this.rawRequest('POST', `${this.url}/auth/challenge`)
    if (!challenge.ok) throw httpError(challenge)
    const { nonce } = JSON.parse(challenge.raw) as { nonce?: string }
    if (typeof nonce !== 'string') throw new Error('signet: challenge returned no nonce')
    const body: Record<string, unknown> = {
      did: this.identity.did,
      nonce,
      // The preimage is domain-separated (SPEC §7.1): the same key signs
      // attestations and manifests, so a server-chosen nonce must never be
      // able to reproduce one of those signed documents.
      sig: signMessage(this.identity.privateKey, `${AUTH_PREIMAGE_PREFIX}${nonce}`),
    }
    if (this.attestations.length) body.attestations = this.attestations
    const verified = await this.rawRequest(
      'POST',
      `${this.url}/auth/verify`,
      {
        'content-type': 'application/json',
      },
      JSON.stringify(body),
    )
    if (!verified.ok) throw httpError(verified)
    const data = JSON.parse(verified.raw) as { token?: string; expiresAt?: string }
    if (typeof data.token !== 'string') throw new Error('signet: verify returned no token')
    const expMs = data.expiresAt ? Date.parse(data.expiresAt) : Number.NaN
    this.token = {
      value: data.token,
      expiresAt: Number.isFinite(expMs) ? expMs : Date.now() + 60_000,
    }
  }

  /**
   * Bare fetch on a clock, no auth, with bounded retries on 429 - the
   * server's per-DID token bucket refills continuously, so a rate-limited
   * request that sleeps the server's Retry-After hint (jittered so parallel
   * callers do not stampede the moment the bucket refills) almost always
   * lands on a subsequent attempt. When no hint is present the wait backs
   * off exponentially instead. Exhaustion surfaces the 429 as a normal
   * error rather than spinning forever.
   */
  private async rawRequest(
    method: string,
    url: string,
    headers?: Record<string, string>,
    body?: string,
    rateAttempts = 0,
  ): Promise<Answer> {
    try {
      const res = await this.fetchFn(url, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(this.timeoutMs),
      })
      // A failed body read is a failed request, not an empty one - swallowing
      // it would turn a broken response into a phantom "empty body" answer.
      const raw = await res.text()
      const retryAfterSec = Number(res.headers.get('retry-after'))
      const retryAfterMs =
        res.status === 429 && Number.isFinite(retryAfterSec) && retryAfterSec > 0
          ? retryAfterSec * 1000
          : undefined
      if (res.status === 429 && rateAttempts < this.rateLimitRetries) {
        const wait = Math.min(retryAfterMs ?? 250 * 2 ** rateAttempts, RATE_LIMIT_MAX_WAIT_MS)
        await sleep(wait * (1 + Math.random() * RATE_LIMIT_JITTER))
        return this.rawRequest(method, url, headers, body, rateAttempts + 1)
      }
      return { ok: res.ok, status: res.status, statusText: res.statusText, raw }
    } catch (err) {
      if ((err as Error)?.name === 'TimeoutError') {
        throw new SignetTimeoutError(`${method} ${url}`, this.timeoutMs)
      }
      throw err
    }
  }

  /**
   * An authenticated request: bearer attached, and a single re-auth + retry
   * on 401 so an expired token mid-session is transparent.
   */
  private async request(
    method: string,
    path: string,
    opts?: { body?: unknown; retried?: boolean },
  ): Promise<Answer> {
    if (!this.token || this.token.expiresAt <= Date.now()) await this.authenticate()
    const headers: Record<string, string> = { authorization: `Bearer ${this.token!.value}` }
    if (opts?.body !== undefined) headers['content-type'] = 'application/json'
    const res = await this.rawRequest(
      method,
      `${this.url}${path}`,
      headers,
      opts?.body !== undefined ? JSON.stringify(opts.body) : undefined,
    )
    if (res.status === 401 && !opts?.retried) {
      this.token = null
      return this.request(method, path, { ...opts, retried: true })
    }
    return res
  }

  private endpoint(): string {
    return `/signet/${encodeURIComponent(this.namespace)}`
  }

  private entryPath(entryKey: string): string {
    return `${this.endpoint()}/${entryKey.split('/').map(encodeURIComponent).join('/')}`
  }

  /** The ?view=hashes map, or null when the signet does not exist yet. */
  private async hashesView(): Promise<Record<string, string> | null> {
    const res = await this.request('GET', `${this.endpoint()}?view=hashes`)
    if (res.status === 404) {
      const err = httpError(res)
      // Only the server's own "nothing here" is emptiness; any other 404 is
      // a wrong URL or a proxy, not an empty signet.
      if (err.code !== 'empty') throw err
      return null
    }
    if (!res.ok) throw httpError(res)
    return JSON.parse(res.raw) as Record<string, string>
  }

  /** The ?view=integrity entry, or a status explaining its absence. */
  private async integrityView(): Promise<
    { status: 'ok'; blob: string } | { status: 'no_namespace' } | { status: 'no_entry' }
  > {
    const res = await this.request('GET', `${this.endpoint()}?view=integrity`)
    if (res.status === 404) {
      const code = httpError(res).code
      if (code === 'empty') return { status: 'no_namespace' }
      if (code === 'entry_not_found') return { status: 'no_entry' }
      throw httpError(res)
    }
    if (!res.ok) throw httpError(res)
    const body = JSON.parse(res.raw) as { entry?: unknown }
    if (typeof body.entry !== 'string') {
      throw new Error('signet: integrity view carried no entry')
    }
    return { status: 'ok', blob: body.entry }
  }

  // ─── Integrity manifest (SN-040/041) ──────────────────────────────────

  /**
   * Decrypt, parse, and verify a signed manifest blob. Fail closed on every
   * defect: bad signature, wrong signer, wrong genesis, or a seq that went
   * backwards. A manifest re-presented at the same seq must be byte-identical
   * to the one already verified - equal seq is not a rollback, but equal seq
   * with different bytes is a replacement and fails.
   */
  private verifyManifestBlob(blob: string): VerifiedManifest {
    let plaintext: string
    try {
      plaintext = decryptEntry(this.encKey, MANIFEST_ENTRY_KEY, blob)
    } catch (err) {
      throw new SignetDecryptError(MANIFEST_ENTRY_KEY, (err as Error).message)
    }
    let parsedJson: unknown
    try {
      parsedJson = JSON.parse(plaintext)
    } catch {
      throw new SignetIntegrityError('signet: integrity manifest is not JSON')
    }
    const parsed = SignedManifest.safeParse(parsedJson)
    if (!parsed.success) {
      throw new SignetIntegrityError('signet: integrity manifest is malformed')
    }
    const signed = parsed.data
    if (signed.manifest.genesisDid !== this.genesisDid) {
      throw new SignetIntegrityError('signet: manifest names a different genesis DID')
    }
    if (signed.did !== this.authorizedDid()) {
      throw new SignetIntegrityError(
        `signet: manifest signed by ${signed.did}, which is not the authorized key for this signet`,
      )
    }
    // The signature is verified over the canonical form of the RAW manifest
    // value, not the schema-parsed object: a field a newer spec adds must
    // survive into the signed bytes or every older reader would reject the
    // manifest outright. Schema stripping stays useful for field access.
    const rawManifest = (parsedJson as { manifest?: unknown }).manifest
    const canonical = canonicalJson(rawManifest)
    if (!verifyDidSignature(signed.did, canonical, signed.sig)) {
      throw new SignetIntegrityError('signet: integrity manifest signature is invalid')
    }
    const seq = signed.manifest.seq
    if (seq < this.lastSeq) {
      throw new SignetIntegrityError(`signet: manifest seq rolled back (${seq} < ${this.lastSeq})`)
    }
    if (
      seq === this.lastSeq &&
      this.lastManifestCanonical !== null &&
      canonical !== this.lastManifestCanonical
    ) {
      throw new SignetIntegrityError(
        `signet: manifest at seq ${seq} differs from the manifest already verified`,
      )
    }
    return { seq, canonical, signed, plaintext }
  }

  /**
   * Build + sign the next manifest over a projected entry-hash map. The
   * manifest's own key is never listed - a self-hash cannot exist.
   * Returns both the encrypted-entry plaintext and the canonical form the
   * SN-041 same-seq check compares against later.
   */
  private signManifest(
    entries: Record<string, string>,
    seq: number,
    tombstones: Record<string, number> | undefined,
    signer: Identity,
  ): { plaintext: string; canonical: string } {
    const manifest = {
      seq,
      specVersion: SPEC_VERSION,
      genesisDid: this.genesisDid,
      entries,
      ...(tombstones && Object.keys(tombstones).length ? { tombstones } : {}),
    }
    const signed: SignedManifest = {
      manifest,
      did: signer.did,
      sig: signMessage(signer.privateKey, canonicalJson(manifest)),
    }
    return { plaintext: canonicalJson(signed), canonical: canonicalJson(manifest) }
  }

  /** Fetch + verify the remote manifest. Null when the signet is empty. */
  private async remoteManifest(): Promise<VerifiedManifest | null> {
    const view = await this.integrityView()
    if (view.status === 'no_namespace') return null
    if (view.status === 'no_entry') {
      // Entries exist (the namespace does) but nothing signed them - a state
      // this client never produces. Fail closed rather than build on it.
      throw new SignetIntegrityError(
        'signet: namespace has entries but no signed integrity manifest',
      )
    }
    return this.verifyManifestBlob(view.blob)
  }

  private adoptManifest(v: VerifiedManifest): void {
    this.lastSeq = v.seq
    this.lastManifestCanonical = v.canonical
  }

  // ─── Public operations ────────────────────────────────────────────────

  /**
   * Publish a new signet: `identity/did.json` plus the first signed
   * integrity manifest. Refuses to run against a namespace that already
   * holds a signet - re-init would look identical to a wipe.
   */
  async init(): Promise<PushResult> {
    if ((await this.hashesView()) !== null) {
      throw new Error('signet: namespace already holds a signet; refusing to re-init')
    }
    return this.push({ 'identity/did.json': didDocument(this.genesisDid) })
  }

  /**
   * Encrypt + delta-push entries, then publish the next signed manifest.
   *
   * Plaintext is scanned for credential shapes BEFORE encryption (SN-110).
   * Deterministic encryption makes unchanged entries produce identical
   * ciphertext, so only entries whose ciphertext hash differs are uploaded.
   * `identity/manifest.json` is client-managed: a caller-supplied entry under
   * that key is dropped and replaced by the manifest this push signs.
   *
   * Grant and config rules are enforced here, before any request goes out, so
   * a direct push cannot route around the MCP tools: no entry under `grants/`
   * may be written or deleted (grants enter only through `recordGrant`, and
   * they are records only; SN-061/SN-062), and no `config/` key matching the
   * SN-070 denylist may be written (SN-070).
   *
   * A push that changes nothing sends no PUT and does not burn a manifest
   * seq. A `skipped` response from the server is surfaced as a thrown
   * SignetSkippedError - never a silent drop (SN-081).
   *
   * With `expectedSeq`, the push is conditional on the store still being at
   * that manifest sequence. If another writer committed first, the push
   * throws SignetConflictError before anything is uploaded.
   */
  async push(
    entries: Record<string, string>,
    opts?: {
      deletions?: string[]
      /** Sign the new manifest with this key instead of the active identity. */
      signer?: Identity
      /** Require the store to be at this manifest sequence (concurrent-writer guard). */
      expectedSeq?: number
      /** Called before upload with existing keys this push replaces with a different value. */
      onOverwrite?: (entryKeys: string[]) => void
    },
  ): Promise<PushResult> {
    for (const key of Object.keys(entries)) {
      if (key === MANIFEST_ENTRY_KEY || !EntryKey.safeParse(key).success) continue
      const refusal = pushPolicyRefusal(key, 'write')
      if (refusal) throw new SignetPolicyError(refusal)
    }
    for (const key of opts?.deletions ?? []) {
      if (key === MANIFEST_ENTRY_KEY) continue
      const refusal = pushPolicyRefusal(key, 'delete')
      if (refusal) throw new SignetPolicyError(refusal)
    }
    return this.pushUnchecked(entries, opts)
  }

  /**
   * Record one holder-confirmed grant under `grants/<id>.json` (SN-060/062).
   * This is the only client path that writes under `grants/`: the grant must
   * parse against the SN-060 vocabulary and its id must form a single flat
   * key segment. Recording stores a record only; nothing applies it (SN-061).
   * With `expectedSeq`, recording is conditional on the store still being at
   * that manifest sequence and throws SignetConflictError if it moved.
   */
  async recordGrant(grant: Grant, opts?: { expectedSeq?: number }): Promise<PushResult> {
    const parsed = Grant.safeParse(grant)
    if (!parsed.success) {
      const issues = parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ')
      throw new SignetPolicyError(
        `signet: refusing to record a malformed grant (SN-060): ${issues}`,
      )
    }
    const id = parsed.data.id
    if (!isKeySegment(id)) {
      throw new SignetPolicyError(
        `signet: refusing to record grant with id ${JSON.stringify(id)}: the id must be one key segment`,
      )
    }
    const entryKey = `grants/${id}.json`
    if (!EntryKey.safeParse(entryKey).success) {
      throw new SignetPolicyError(`signet: refusing to record grant at invalid key ${entryKey}`)
    }
    return this.pushUnchecked({ [entryKey]: `${JSON.stringify(parsed.data, null, 2)}\n` }, opts)
  }

  private async pushUnchecked(
    entries: Record<string, string>,
    opts?: {
      deletions?: string[]
      /** Sign the new manifest with this key instead of the active identity. */
      signer?: Identity
      /** Require the store to be at this manifest sequence (concurrent-writer guard). */
      expectedSeq?: number
      /** Called before upload with existing keys this push replaces with a different value. */
      onOverwrite?: (entryKeys: string[]) => void
    },
  ): Promise<PushResult> {
    const manifestSigner = opts?.signer ?? this.identity
    // Strip the client-managed key before scanning/uploading user content.
    const userEntries = Object.fromEntries(
      Object.entries(entries).filter(([k]) => k !== MANIFEST_ENTRY_KEY),
    )
    for (const key of Object.keys(userEntries)) {
      if (!EntryKey.safeParse(key).success) {
        throw new Error(`signet: invalid entry key ${JSON.stringify(key)}`)
      }
    }
    const findings = enforce(userEntries, this.scanMode)
    if (findings.length) {
      if (this.onScanWarning) this.onScanWarning(findings)
      else console.warn(`[signet] ${findings.length} potential secret(s) in pushed entries`)
    }

    const deletions = (opts?.deletions ?? []).filter(k => k !== MANIFEST_ENTRY_KEY)
    const deletionSet = new Set(deletions)

    // Causal base for tombstone checks: the seq this push was issued
    // against. Across stale-base retries the remote advances but the
    // caller's intent was formed here, so a deletion recorded after this
    // point still outranks these writes (SN-084).
    let intentBase = -1
    // A conflicted guarded push must leave the verified seq and same-seq
    // pin as they were before the push, including a seq adopted on an earlier
    // attempt: a failed write must not move the guard floor later writes use.
    const seqBefore = this.lastSeq
    const canonicalBefore = this.lastManifestCanonical

    // Concurrent writers: a 409 means the manifest moved under this push,
    // so re-read, re-merge the caller's delta onto the new base, and retry,
    // bounded so a contested namespace cannot spin forever (SN-083).
    const maxAttempts = 4
    for (let attempt = 1; ; attempt++) {
      const [hashes, remote] = await Promise.all([this.hashesView(), this.remoteManifest()])
      const baseSeq = remote?.seq ?? 0
      // Check before adopting: a conflicted push must not move this client's
      // verified seq, or an unchanged retry would pass the guard without a read.
      if (opts?.expectedSeq !== undefined && baseSeq !== opts.expectedSeq) {
        this.lastSeq = seqBefore
        this.lastManifestCanonical = canonicalBefore
        throw new SignetConflictError(this.namespace, opts.expectedSeq, baseSeq)
      }
      if (remote) this.adoptManifest(remote)
      if (intentBase < 0) intentBase = baseSeq

      // The VERIFIED manifest is the only trusted map of what the store holds.
      // The unsigned hashes view is a hint for the base precondition and delta
      // detection; if its key set disagrees with the verified manifest the
      // store is lying to one of the two views, and signing its version of the
      // world into the next manifest would sign in entries the holder never
      // wrote. Fail closed (SN-041).
      const remoteEntries = remote?.signed.manifest.entries ?? {}
      const viewKeys = Object.keys(hashes ?? {}).filter(k => k !== MANIFEST_ENTRY_KEY)
      if (
        viewKeys.length !== Object.keys(remoteEntries).length ||
        viewKeys.some(k => !(k in remoteEntries))
      ) {
        throw new SignetIntegrityError(
          'signet: the unsigned hashes view disagrees with the verified integrity manifest',
        )
      }

      const remoteTombstones = remote?.signed.manifest.tombstones ?? {}
      const toUpload: Record<string, string> = {}
      const uploaded: string[] = []
      const unchanged: string[] = []
      const tombstoned: string[] = []
      const overwriteCandidates: { key: string; plaintext: string }[] = []
      // The next manifest's entry map starts from the verified manifest's
      // entries - never from the unsigned view.
      const nextHashes: Record<string, string> = { ...remoteEntries }
      for (const k of deletions) delete nextHashes[k]

      for (const [entryKey, plaintext] of Object.entries(userEntries)) {
        // A deletion tombstoned after this push's intent-base outranks the
        // write: the caller could not have seen the delete when it formed
        // its intent. A writer whose base includes the tombstone may re-add.
        const tombstone = remoteTombstones[entryKey]
        if (tombstone !== undefined && tombstone > intentBase) {
          tombstoned.push(entryKey)
          continue
        }
        const b64 = encryptEntry(this.encKey, entryKey, plaintext)
        const hash = ciphertextHash(b64)
        if (!deletionSet.has(entryKey) && remoteEntries[entryKey] === hash) {
          unchanged.push(entryKey)
          continue
        }
        if (!deletionSet.has(entryKey) && remoteEntries[entryKey] !== undefined) {
          overwriteCandidates.push({ key: entryKey, plaintext })
        }
        nextHashes[entryKey] = hash
        toUpload[entryKey] = b64
        uploaded.push(entryKey)
      }

      // A key that already exists with a different plaintext is replaced by
      // this push. Decrypt the stored value so a hash difference after a key
      // change is not reported as an overwrite when the value is the same.
      const overwritten: string[] = []
      if (overwriteCandidates.length > 0) {
        const prior = await this.fetchEntries(
          remoteEntries,
          overwriteCandidates.map(c => c.key),
        )
        for (const c of overwriteCandidates) {
          if (prior[c.key] !== c.plaintext) overwritten.push(c.key)
        }
      }

      const seq = baseSeq + 1
      // New tombstones record the seq their deletion publishes at.
      const nextTombstones: Record<string, number> = { ...remoteTombstones }
      for (const k of deletions) {
        if (remoteEntries[k] !== undefined) nextTombstones[k] = seq
      }
      // Bounded: keep the newest markers so the field cannot grow forever.
      const tombKeys = Object.keys(nextTombstones).sort(
        (a, b) => nextTombstones[b]! - nextTombstones[a]!,
      )
      for (const k of tombKeys.slice(TOMBSTONE_CAP)) delete nextTombstones[k]
      const tombstones = Object.keys(nextTombstones).length ? nextTombstones : undefined

      const changed = uploaded.length > 0 || deletions.some(k => remoteEntries[k] !== undefined)
      if (!changed) {
        return {
          namespace: this.namespace,
          seq: baseSeq,
          uploaded,
          unchanged,
          deleted: [],
          overwritten,
          tombstoned,
        }
      }

      if (overwritten.length > 0) opts?.onOverwrite?.(overwritten)

      const { plaintext: manifestPlaintext, canonical: manifestCanonical } = this.signManifest(
        nextHashes,
        seq,
        tombstones,
        manifestSigner,
      )
      toUpload[MANIFEST_ENTRY_KEY] = encryptEntry(
        this.encKey,
        MANIFEST_ENTRY_KEY,
        manifestPlaintext,
      )
      uploaded.push(MANIFEST_ENTRY_KEY)

      const res = await this.request('PUT', this.endpoint(), {
        body: {
          base: hashes === null ? null : manifestHash(hashes),
          entries: toUpload,
          ...(deletions.length ? { deletions } : {}),
        },
      })
      if (!res.ok) {
        if (res.status === 409 && attempt < maxAttempts) continue
        throw httpError(res)
      }
      const result = JSON.parse(res.raw) as {
        base?: string
        accepted?: string[]
        deleted?: string[]
        skipped?: { key: string; reason: string }[]
        reclaimPending?: unknown
      }
      const skipped = result.skipped ?? []
      if (skipped.length) {
        // Entries the store refused must not stay named in the manifest this
        // push just published, or every later pull would fetch-and-fail on
        // blobs that never landed. Publish a corrected manifest over the
        // entries that were actually accepted, then surface the refusal.
        // lastSeq/lastManifestCanonical stay at the adopted remote state: the
        // corrected manifest's bytes are not the ones this client signed
        // optimistically, so the SN-041 same-seq pin must not record them.
        const repaired: Record<string, string> = { ...nextHashes }
        for (const s of skipped) delete repaired[s.key]
        const fix = this.signManifest(repaired, seq, tombstones, manifestSigner)
        const fixRes = await this.request('PUT', this.endpoint(), {
          body: {
            ...(typeof result.base === 'string' ? { base: result.base } : {}),
            entries: {
              [MANIFEST_ENTRY_KEY]: encryptEntry(this.encKey, MANIFEST_ENTRY_KEY, fix.plaintext),
            },
          },
        })
        if (!fixRes.ok) throw httpError(fixRes)
        throw new SignetSkippedError(skipped, result.accepted ?? [])
      }
      this.lastSeq = seq
      this.lastManifestCanonical = manifestCanonical
      return {
        namespace: this.namespace,
        seq,
        uploaded,
        unchanged,
        deleted: result.deleted ?? [],
        overwritten,
        tombstoned,
        ...(result.reclaimPending === true ? { reclaimPending: true } : {}),
      }
    }
  }

  /**
   * Fetch + verify + decrypt one manifest-named entry. A blob the manifest
   * does not name, or that fails GCM, is a hard error, never a silent skip.
   */
  private async fetchEntry(entryKey: string, expectedHash: string): Promise<string> {
    const res = await this.request('GET', this.entryPath(entryKey))
    if (!res.ok) throw httpError(res)
    const body = JSON.parse(res.raw) as { entry?: unknown; hash?: unknown }
    if (typeof body.entry !== 'string') {
      throw new SignetIntegrityError(`signet: no blob in the response for "${entryKey}"`)
    }
    if (body.hash !== expectedHash || ciphertextHash(body.entry) !== expectedHash) {
      throw new SignetIntegrityError(
        `signet: ciphertext hash mismatch for "${entryKey}" - blob does not match the manifest`,
      )
    }
    try {
      return decryptEntry(this.encKey, entryKey, body.entry)
    } catch (err) {
      throw new SignetDecryptError(entryKey, (err as Error).message)
    }
  }

  /**
   * Fetch `keys` (a subset of the verified manifest's entries) in bounded
   * parallel chunks, assembled into the result in manifest order.
   */
  private async fetchEntries(
    manifestEntries: Record<string, string>,
    keys: string[],
  ): Promise<Record<string, string>> {
    const entries: Record<string, string> = {}
    const CHUNK = 8
    for (let i = 0; i < keys.length; i += CHUNK) {
      const chunk = keys.slice(i, i + CHUNK)
      const plaintexts = await Promise.all(
        chunk.map(entryKey => this.fetchEntry(entryKey, manifestEntries[entryKey]!)),
      )
      for (let j = 0; j < chunk.length; j++) entries[chunk[j]!] = plaintexts[j]!
    }
    return entries
  }

  /**
   * Verify the remote integrity manifest under this client's credentials and
   * return its seq, or null when the namespace holds no signet. Downloads no
   * entry bodies. Used to reconcile an interrupted re-key (SN-104).
   */
  async probeManifestSeq(): Promise<number | null> {
    const remote = await this.remoteManifest()
    if (!remote) return null
    this.adoptManifest(remote)
    return remote.seq
  }

  /**
   * Pull + decrypt every entry. The signed manifest is verified first
   * (SN-041), then each blob's ciphertext hash is checked against it before
   * decryption - a blob the manifest does not name, or that fails GCM, is a
   * hard error, never a silent skip.
   */
  async pull(): Promise<PullResult> {
    const remote = await this.remoteManifest()
    if (!remote) return { namespace: this.namespace, seq: 0, entries: {} }
    this.adoptManifest(remote)

    const manifestEntries = remote.signed.manifest.entries
    const entries = await this.fetchEntries(manifestEntries, Object.keys(manifestEntries))
    // The manifest itself is signet state too; expose it as an entry so a
    // pulled directory carries the complete document set.
    entries[MANIFEST_ENTRY_KEY] = remote.plaintext
    return { namespace: this.namespace, seq: remote.seq, entries }
  }

  /**
   * Pull + decrypt only the entries under one section (the first key
   * segment), with the same verification discipline as pull(): the signed
   * manifest is verified once, then each fetched blob is hash-checked
   * against it before decryption. Callers that need a single section (the
   * MCP tools' config_get/grant_list) pay for that section's blobs rather
   * than the whole signet.
   */
  async pullSection(section: Section): Promise<Record<string, string>> {
    const remote = await this.remoteManifest()
    if (!remote) return {}
    this.adoptManifest(remote)

    const manifestEntries = remote.signed.manifest.entries
    const prefix = `${section}/`
    const keys = Object.keys(manifestEntries).filter(k => k.startsWith(prefix))
    return this.fetchEntries(manifestEntries, keys)
  }

  /**
   * The ?view=hashes map: every stored entry key with its ciphertext hash,
   * no bodies. Empty object when the signet does not exist yet. This is
   * the cheap enumeration path for callers (the MCP adapter's list tool)
   * that need keys without downloading and decrypting every entry.
   */
  async hashes(): Promise<Record<string, string>> {
    return (await this.hashesView()) ?? {}
  }

  /**
   * The bare namespace view: per-entry `{hash, size, updatedAt}` metadata,
   * no bodies. Empty object when the signet does not exist yet. This view
   * is unsigned store output - `updatedAt` is the server's own clock stamp,
   * useful as an ordering hint (e.g. "most recently mirrored session") but
   * never as integrity evidence: content reads still verify against the
   * signed manifest.
   */
  async manifestView(): Promise<Record<string, ManifestEntry>> {
    const res = await this.request('GET', this.endpoint())
    if (res.status === 404) {
      const err = httpError(res)
      if (err.code !== 'empty') throw err
      return {}
    }
    if (!res.ok) throw httpError(res)
    const parsed = Manifest.safeParse(JSON.parse(res.raw))
    if (!parsed.success) {
      throw new Error('signet: manifest view carried malformed entry metadata')
    }
    return parsed.data.entries
  }

  /**
   * Read + decrypt several entries against ONE verified manifest: verify
   * once, then fetch each blob in bounded parallel and hash-check it the
   * same way readEntry does. A key the verified manifest does not name
   * throws SignetEntryMissing - distinct from SignetIntegrityError so a
   * caller can map absence to "not stored" without swallowing real
   * corruption.
   */
  async readEntries(keys: string[]): Promise<Record<string, string>> {
    if (keys.length === 0) return {}
    const remote = await this.remoteManifest()
    if (!remote) throw new SignetEntryMissing(keys[0]!, keys)
    this.adoptManifest(remote)
    const manifestEntries = remote.signed.manifest.entries
    const missing = keys.filter(k => !Object.hasOwn(manifestEntries, k))
    if (missing.length > 0) throw new SignetEntryMissing(missing[0]!, missing)
    return this.fetchEntries(manifestEntries, keys)
  }

  /**
   * Read and decrypt one entry, verified against the signed manifest
   * (SN-041): the fetched blob's ciphertext hash must equal the hash the
   * verified manifest names for the key, and GCM must authenticate under
   * that key. Returns null when the signet does not exist or the manifest
   * does not name the key; a blob the manifest does not name can never reach
   * decryption. With `{ adopt: false }`, the verified seq is not recorded as
   * this client's manifest seq (used by reads inside a guarded write).
   */
  async readEntry(entryKey: string, opts?: { adopt?: boolean }): Promise<string | null> {
    const remote = await this.remoteManifest()
    if (!remote) return null
    if (opts?.adopt !== false) this.adoptManifest(remote)
    const expectedHash = remote.signed.manifest.entries[entryKey]
    if (expectedHash === undefined) return null
    return this.fetchEntry(entryKey, expectedHash)
  }

  /**
   * Rotate the signing key (SN-050/051): generate the successor, sign the
   * attestation with the CURRENT key, and record it under
   * `identity/rotations/<seq>.json` in the signet. Returns everything the
   * caller needs to update custody - the successor key's PKCS8 and the
   * extended chain to present on the next auth.
   */
  async rotate(): Promise<{
    attestation: RotationAttestation
    successor: Identity
    seq: number
    chain: RotationAttestation[]
  }> {
    const successor = generateIdentity()
    const seq = this.attestations.length + 1
    const prevHash =
      seq === 1
        ? GENESIS_PREV_HASH
        : attestationHash(this.attestations[this.attestations.length - 1]!)
    const attestation = buildRotationAttestation({
      genesisDid: this.genesisDid,
      signer: this.identity.privateKey,
      newDid: successor.did,
      seq,
      prevHash,
    })
    // Sign the manifest this rotation publishes with the successor key: once
    // the chain names the successor, the retired key no longer verifies
    // manifests, so the holder's next client must find a terminal-signed one.
    await this.push(
      { [`identity/rotations/${seq}.json`]: `${canonicalJson(attestation)}\n` },
      { signer: successor },
    )
    return { attestation, successor, seq, chain: [...this.attestations, attestation] }
  }

  /**
   * Build the successor key and rotation attestation for a re-key (SN-104)
   * without contacting the server. `signet rekey` saves this plan in custody
   * before it publishes, so a crash at any point leaves the new secrets
   * recoverable; pass the plan to rekey() to keep the same successor on
   * every retry.
   */
  prepareRekey(newPassphrase: string): RekeyPlan {
    if (typeof newPassphrase !== 'string' || newPassphrase.trim() === '') {
      throw new Error('signet: the new passphrase must not be empty')
    }
    if (deriveKey(newPassphrase, this.namespace).equals(this.encKey)) {
      throw new Error('signet: the new passphrase matches the current one')
    }
    const successor = generateIdentity()
    const seq = this.attestations.length + 1
    const prevHash =
      seq === 1
        ? GENESIS_PREV_HASH
        : attestationHash(this.attestations[this.attestations.length - 1]!)
    const attestation = buildRotationAttestation({
      genesisDid: this.genesisDid,
      signer: this.identity.privateKey,
      newDid: successor.did,
      seq,
      prevHash,
    })
    return {
      passphrase: newPassphrase,
      successor,
      attestation,
      chain: [...this.attestations, attestation],
    }
  }

  /**
   * Re-key the signet (SN-104): re-encrypt every current entry and the
   * integrity manifest under a key derived from `newPassphrase`, publish the
   * next manifest signed by a fresh successor signing key, and present the
   * extended rotation chain so the old signing key retires at the server.
   *
   * The whole state changes in one PUT built on the verified manifest's
   * base, so the store never holds a manifest that mixes old-key and
   * new-key blobs. A stale base (another writer committed first) re-reads
   * and re-encrypts under the original key, bounded to 4 attempts. Any entry
   * that fails to verify or decrypt fails the operation before any upload.
   *
   * `plan`, when given, comes from prepareRekey() and pins the successor so
   * the caller can persist the new secrets before this network call.
   *
   * On success this client switches itself to the new key and successor
   * identity, so the caller can keep using it; the caller must still save
   * the returned passphrase, successor key, and chain in custody.
   */
  async rekey(newPassphrase: string, plan?: RekeyPlan): Promise<RekeyResult> {
    if (typeof newPassphrase !== 'string' || newPassphrase.trim() === '') {
      throw new Error('signet: the new passphrase must not be empty')
    }
    const newKey = deriveKey(newPassphrase, this.namespace)
    if (newKey.equals(this.encKey)) {
      throw new Error('signet: the new passphrase matches the current one')
    }
    const prepared = plan ?? this.prepareRekey(newPassphrase)
    if (prepared.passphrase !== newPassphrase) {
      throw new Error('signet: the re-key plan was prepared for a different passphrase')
    }
    if (
      prepared.chain.length !== this.attestations.length + 1 ||
      canonicalJson(prepared.chain.slice(0, -1)) !== canonicalJson(this.attestations) ||
      canonicalJson(prepared.attestation) !==
        canonicalJson(prepared.chain[prepared.chain.length - 1])
    ) {
      throw new Error("signet: the re-key plan does not extend this client's rotation chain")
    }
    const { successor, attestation, chain } = prepared
    const attestationKey = `identity/rotations/${attestation.seq}.json`
    const attestationText = `${canonicalJson(attestation)}\n`

    const maxAttempts = 4
    for (let attempt = 1; ; attempt++) {
      const remote = await this.remoteManifest()
      if (!remote) throw new Error('signet: no signet in this namespace to re-key')
      const hashes = await this.hashesView()
      if (hashes === null) {
        throw new SignetIntegrityError('signet: namespace has a manifest but no hashes view')
      }
      // Same fail-closed check as push: the unsigned hashes view must agree
      // with the verified manifest before its hash is used as the base.
      const oldEntries = remote.signed.manifest.entries
      const viewKeys = Object.keys(hashes).filter(k => k !== MANIFEST_ENTRY_KEY)
      if (
        viewKeys.length !== Object.keys(oldEntries).length ||
        viewKeys.some(k => !(k in oldEntries))
      ) {
        throw new SignetIntegrityError(
          'signet: the unsigned hashes view disagrees with the verified integrity manifest',
        )
      }
      if (Object.hasOwn(oldEntries, attestationKey)) {
        throw new SignetIntegrityError(
          `signet: the signet already holds ${attestationKey}; its rotation chain is ahead of this custody`,
        )
      }
      // Decrypt every entry under the OLD key before anything is uploaded.
      const plaintexts = await this.fetchEntries(oldEntries, Object.keys(oldEntries))
      const nextEntries: Record<string, string> = {
        ...plaintexts,
        [attestationKey]: attestationText,
      }
      const nextHashes: Record<string, string> = {}
      const toUpload: Record<string, string> = {}
      for (const [entryKey, plaintext] of Object.entries(nextEntries)) {
        const b64 = encryptEntry(newKey, entryKey, plaintext)
        nextHashes[entryKey] = ciphertextHash(b64)
        toUpload[entryKey] = b64
      }
      const nextSeq = remote.seq + 1
      const tombstones = remote.signed.manifest.tombstones
      const signedManifest = this.signManifest(nextHashes, nextSeq, tombstones, successor)
      toUpload[MANIFEST_ENTRY_KEY] = encryptEntry(
        newKey,
        MANIFEST_ENTRY_KEY,
        signedManifest.plaintext,
      )

      const res = await this.request('PUT', this.endpoint(), {
        body: { base: manifestHash(hashes), entries: toUpload },
      })
      if (!res.ok) {
        if (res.status === 409 && attempt < maxAttempts) continue
        throw httpError(res)
      }
      const result = JSON.parse(res.raw) as {
        base?: string
        erasure?: unknown
        skipped?: { key: string; reason: string }[]
        reclaimPending?: unknown
      }
      const erasure = result.erasure === 'retains' ? 'retains' : 'erases'
      const reclaimPending = result.reclaimPending === true
      const skipped = result.skipped ?? []
      let lastCanonical = signedManifest.canonical
      if (skipped.length) {
        // Publish a corrected manifest over the entries that actually landed,
        // the same repair pushUnchecked does (SN-081).
        const repaired: Record<string, string> = { ...nextHashes }
        for (const s of skipped) delete repaired[s.key]
        const fix = this.signManifest(repaired, nextSeq, tombstones, successor)
        const fixRes = await this.request('PUT', this.endpoint(), {
          body: {
            ...(typeof result.base === 'string' ? { base: result.base } : {}),
            entries: {
              [MANIFEST_ENTRY_KEY]: encryptEntry(newKey, MANIFEST_ENTRY_KEY, fix.plaintext),
            },
          },
        })
        if (!fixRes.ok) throw httpError(fixRes)
        lastCanonical = fix.canonical
      }

      // Switch this client to the new key before any further request. The
      // old token belonged to the retired key, so drop it. Authenticating
      // now presents the new chain, which retires the old signing key at the
      // server (SN-052) before this call returns.
      this.identity = successor
      this.attestations = chain
      this.encKey = newKey
      this.lastSeq = nextSeq
      this.lastManifestCanonical = lastCanonical
      this.token = null
      let chainPublished = true
      try {
        await this.authenticate()
      } catch {
        chainPublished = false
      }
      return {
        namespace: this.namespace,
        passphrase: newPassphrase,
        successor,
        attestation,
        chain: this.attestations,
        seq: nextSeq,
        erasure,
        reclaimPending,
        rekeyed: Object.keys(nextEntries),
        skipped,
        chainPublished,
      }
    }
  }
}

// ─── Error mapping ──────────────────────────────────────────────────────

function httpError(res: Answer): SignetHttpError {
  let code = 'unknown'
  let details: Record<string, unknown> | undefined
  try {
    const body = JSON.parse(res.raw) as {
      error?: { code?: string; details?: Record<string, unknown> }
    }
    if (body.error?.code) code = body.error.code
    details = body.error?.details
  } catch {
    // Not JSON - the raw text is all there is to report.
  }
  return new SignetHttpError(
    `signet ${res.status} ${safeText(res.statusText)}: ${safeText(res.raw)}`,
    res.status,
    code,
    details,
  )
}

const MAX_SERVER_TEXT = 200

/**
 * Bound and de-fang text the server chose before it lands in an Error
 * message - a hostile or broken server could otherwise plant an escape
 * sequence or a fake instruction where a human (or a model) reads it.
 */
function safeText(text: string): string {
  const clean = text
    // biome-ignore lint/suspicious/noControlCharactersInRegex: removing them is the point
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    // biome-ignore lint/suspicious/noControlCharactersInRegex: removing them is the point
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  return clean.length > MAX_SERVER_TEXT ? `${clean.slice(0, MAX_SERVER_TEXT)}...` : clean
}

export { ciphertextHash, decryptEntry, deriveKey, encryptEntry } from './crypto.ts'
export {
  type Finding,
  type ScanMode,
  SecretFoundError,
  scanEntries,
  scanEntry,
} from './secretscan.ts'
