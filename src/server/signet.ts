/**
 * Signet repository operations - the heart of the store.
 *
 * Reads/writes the per-namespace manifest + ciphertext entry blobs through
 * the BlobStore (SN-080). Implements the manifest view, the hashes view for
 * delta sync, single-entry fetch, the integrity-manifest view, and delta
 * upsert. All values flowing through here are ciphertext; this module cannot
 * and does not decrypt anything.
 *
 * Concurrency note: writes to a single namespace are serialized with an
 * in-process async lock (SN-082) so two concurrent PUTs can't clobber each
 * other's read-modify-write. Correct for a single instance; a multi-instance
 * deployment moves the manifest behind a conditional write.
 */

import { createHash } from 'node:crypto'
import { ContentHash, Manifest, type ManifestEntry } from '../types/index.ts'
import { withLock } from './lock.ts'
import { logJsonLine } from './log.ts'
import { namespaceSlug, sha256Hex, validateEntryKey } from './namespace.ts'
import { caps, checkProjectedCaps } from './quota.ts'
import {
  type BlobStore,
  blobPath,
  blobPrefix,
  type Erasure,
  getStore,
  manifestPath,
  reclaimPath,
} from './store/blob.ts'

/** Thrown when a namespace's manifest cannot be parsed. Surfaces as HTTP 503. */
export class UnreadableManifestError extends Error {
  readonly code = 'manifest_unreadable'
  constructor() {
    super('namespace index cannot be read')
    this.name = 'UnreadableManifestError'
  }
}

/**
 * Thrown when a write's `base` disagrees with the manifest it would mutate.
 * Surfaces as HTTP 409; `details.current` carries the manifest hash the
 * caller should have built from, so it can rebase without a second round
 * trip. (The bare hashes view stays a pure {entryKey: hash} map; `base` is
 * the manifest hash defined by `manifestHash` below.)
 */
export class StaleBaseError extends Error {
  readonly code = 'stale_base'
  readonly details: { current: string }
  constructor(current: string) {
    super('write base is out of date')
    this.name = 'StaleBaseError'
    this.details = { current }
  }
}

/** PUT /signet/<ns> body (validated). */
export type UpsertRequest = {
  /** entryKey -> ciphertext (base64). Upsert semantics. */
  entries: Record<string, string>
  /** entryKeys to remove (optional). */
  deletions?: string[]
  /**
   * The manifest hash the writer built from: `manifestHash` of the
   * ?view=hashes map the writer last saw, or null for "the namespace is
   * empty". Optional - a request without it is accepted unconditionally.
   */
  base?: string | null
}

export type UpsertResponse = {
  namespace: string
  /** Manifest hash after this write - the base for the next delta. */
  base: string
  /** Whether this deployment's store actually erases on delete. */
  erasure: Erasure
  /** True while superseded ciphertext is still waiting for a retry purge. */
  reclaimPending: boolean
  accepted: string[]
  deleted: string[]
  skipped: { key: string; reason: string }[]
}

/**
 * The manifest hash a PUT's `base` refers to: sha256 over the sorted
 * `key\thash` lines of the entry-hash map. Both sides can compute it from
 * the bare ?view=hashes map, so the wire never needs a second digest field.
 */
export function manifestHash(entryHashes: Record<string, string>): string {
  const lines = Object.keys(entryHashes)
    .sort()
    .map(k => `${k}\t${entryHashes[k]}`)
    .join('\n')
  return `sha256:${sha256Hex(lines)}`
}

/** The base a writer uses when the namespace does not exist yet. */
const EMPTY_BASE = manifestHash({})

// ─── Manifest helpers ───────────────────────────────────────────────────

/** The namespace's manifest, or null when no manifest blob exists. */
async function readManifest(nsSlug: string): Promise<Manifest | null> {
  const raw = await getStore().get(manifestPath(nsSlug))
  if (!raw) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder().decode(raw))
  } catch {
    // Absent and unreadable are different. Absent is a new namespace;
    // unreadable is a namespace whose index we cannot see, and starting clean
    // there would now be destructive: the commit path reclaims blobs the new
    // manifest does not reference, so an empty manifest would delete every
    // live entry. Refuse and let an operator look.
    throw new UnreadableManifestError()
  }
  const m = Manifest.safeParse(parsed)
  if (!m.success) throw new UnreadableManifestError()
  return m.data
}

async function writeManifest(nsSlug: string, m: Manifest): Promise<void> {
  await getStore().put(manifestPath(nsSlug), new TextEncoder().encode(JSON.stringify(m)))
}

function hashesFrom(m: Manifest): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, meta] of Object.entries(m.entries)) out[k] = meta.hash
  return out
}

// ─── Read paths ─────────────────────────────────────────────────────────

/** Manifest view: entry metadata, no ciphertext bodies. Null if never written. */
export async function getManifest(namespace: string): Promise<{
  namespace: string
  base: string
  erasure: Erasure
  reclaimPending: boolean
  entries: Record<string, ManifestEntry>
} | null> {
  const nsSlug = namespaceSlug(namespace)
  const m = await readManifest(nsSlug)
  if (m === null) return null
  const store = getStore()
  return {
    namespace,
    base: manifestHash(hashesFrom(m)),
    erasure: await store.erasure(),
    reclaimPending: await reclaimPending(nsSlug, store),
    entries: m.entries,
  }
}

/**
 * Hashes view: exactly `{entryKey: sha256-hash}` - the delta-sync contract of
 * SPEC §7.1. Kept as a bare map on purpose: any extra field would be
 * indistinguishable from an entry key to a client iterating it. Null if the
 * namespace was never written.
 */
export async function getHashes(namespace: string): Promise<Record<string, string> | null> {
  const m = await readManifest(namespaceSlug(namespace))
  return m === null ? null : hashesFrom(m)
}

export type EntryRead =
  | { status: 'ok'; entry: { namespace: string; key: string; entry: string; hash: string } }
  | { status: 'no_namespace' }
  | { status: 'no_entry' }
  | { status: 'unreadable' }

/**
 * One entry's ciphertext blob, selected by key. Deliberately not "fetch all
 * and filter": the store is asked for one blob, so a caller proving it can
 * decrypt what is stored pays for one entry instead of the whole namespace.
 *
 * A named-but-missing body is its own refusal (`unreadable`), not `no_entry`:
 * the manifest naming the key is evidence the entry exists, and answering
 * "not found" would tell a client the write never happened.
 */
export async function getEntry(namespace: string, key: string): Promise<EntryRead> {
  const nsSlug = namespaceSlug(namespace)
  const m = await readManifest(nsSlug)
  if (m === null) return { status: 'no_namespace' }
  const meta = m.entries[key]
  if (!meta) return { status: 'no_entry' }
  let bytes: Uint8Array | null = null
  try {
    bytes = await getStore().get(blobPath(nsSlug, meta.hash))
  } catch {
    // A hash that is not a digest cannot name a blob; the read fails below.
  }
  if (!bytes) return { status: 'unreadable' }
  return {
    status: 'ok',
    entry: {
      namespace,
      key,
      entry: Buffer.from(bytes).toString('base64'),
      hash: meta.hash,
    },
  }
}

/** `?view=integrity`: the blob stored under `identity/manifest.json` (SN-040). */
export function getIntegrityManifest(namespace: string): Promise<EntryRead> {
  return getEntry(namespace, 'identity/manifest.json')
}

// ─── Write path ─────────────────────────────────────────────────────────

/**
 * Validate and narrow a PUT body parsed from JSON. Throws on malformed input.
 * Entry-key validation happens per key in `upsert` so bad keys land in the
 * `skipped` list rather than failing the whole batch.
 */
export function parseUpsertBody(raw: unknown): UpsertRequest {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('body must be a JSON object')
  }
  const obj = raw as Record<string, unknown>
  const entries = obj.entries
  if (typeof entries !== 'object' || entries === null || Array.isArray(entries)) {
    throw new Error('`entries` must be an object map of key -> ciphertext')
  }
  for (const [k, v] of Object.entries(entries)) {
    if (typeof v !== 'string') throw new Error(`entry ${JSON.stringify(k)} must be a base64 string`)
  }
  let base: string | null | undefined
  if (obj.base !== undefined) {
    if (
      obj.base !== null &&
      (typeof obj.base !== 'string' || !ContentHash.safeParse(obj.base).success)
    ) {
      throw new Error('`base` must be a sha256:<hex> manifest hash or null')
    }
    base = obj.base
  }
  let deletions: string[] | undefined
  if (obj.deletions !== undefined) {
    if (!Array.isArray(obj.deletions) || obj.deletions.some(d => typeof d !== 'string')) {
      throw new Error('`deletions` must be an array of strings')
    }
    deletions = obj.deletions as string[]
  }
  return { entries: entries as Record<string, string>, deletions, base }
}

/**
 * Apply a delta upsert. Each entry value is base64 ciphertext. We:
 *   - compare `base` to the live manifest hash first - stale base, 409, and
 *     NOTHING commits (SN-081)
 *   - validate each key before it can touch a storage path, skip bad entries
 *   - skip writes whose ciphertext hash already matches (true delta)
 *   - project the resulting manifest in memory and enforce every cap -
 *     per-section and namespace-total breaches fail the WHOLE write before
 *     any byte lands; an oversized entry alone is reported in `skipped`
 *   - commit blobs, then the manifest that publishes them
 *
 * Runs under the per-namespace lock so concurrent PUTs serialize (SN-082).
 */
export async function upsert(
  namespace: string,
  req: UpsertRequest,
  nowIso: string,
): Promise<UpsertResponse> {
  const nsSlug = namespaceSlug(namespace)
  return withLock(`ns:${nsSlug}`, async () => {
    const store = getStore()
    const m = (await readManifest(nsSlug)) ?? { entries: {} }

    // The write precondition, checked before any projection. `base` is the
    // manifest hash the writer built from: a single digest, not a per-entry
    // map, because what a writer needs to know is "did anything move under
    // me", and one hash answers that.
    if (req.base !== undefined) {
      const current = manifestHash(hashesFrom(m))
      const expected = req.base === null ? EMPTY_BASE : req.base
      if (expected !== current) throw new StaleBaseError(current)
    }

    const accepted: string[] = []
    const deleted: string[] = []
    const skipped: { key: string; reason: string }[] = []
    // Defer all mutations so a cap breach can reject the whole request.
    const blobWrites: { path: string; bytes: Uint8Array }[] = []
    const touched = new Set<string>()
    // Blob paths the current manifest names, captured before the projection.
    // A re-key replaces every one of them; the new manifest commits first and
    // then these old-key blobs are purged, even if the store cannot list.
    const previousBlobs = new Set<string>()
    for (const meta of Object.values(m.entries)) previousBlobs.add(blobPath(nsSlug, meta.hash))

    // Deletions first (projected; store.delete deferred to commit).
    for (const key of req.deletions ?? []) {
      try {
        validateEntryKey(key)
      } catch {
        skipped.push({ key, reason: 'invalid_key' })
        continue
      }
      if (m.entries[key]) {
        touched.add(key)
        delete m.entries[key]
        deleted.push(key)
      }
    }

    for (const [key, b64] of Object.entries(req.entries)) {
      try {
        validateEntryKey(key)
      } catch {
        skipped.push({ key, reason: 'invalid_key' })
        continue
      }
      const bytes = decodeBase64(b64)
      if (!bytes) {
        skipped.push({ key, reason: 'invalid_base64' })
        continue
      }
      if (bytes.byteLength > caps.entry) {
        skipped.push({ key, reason: 'entry_too_large' })
        continue
      }
      const hash = sha256Prefixed(bytes)
      if (m.entries[key]?.hash === hash) {
        // Unchanged ciphertext - true delta, nothing to write.
        accepted.push(key)
        continue
      }
      blobWrites.push({ path: blobPath(nsSlug, hash), bytes })
      touched.add(key)
      m.entries[key] = { hash, size: bytes.byteLength, updatedAt: nowIso }
      accepted.push(key)
    }

    const mutated = touched.size > 0
    let pending: boolean
    if (mutated) {
      // All-or-nothing: every cap is enforced against the projected manifest
      // before a single byte is written (SN-081).
      checkProjectedCaps(m.entries)

      // Blobs first, then the manifest that publishes them. A crash before
      // the manifest write leaves orphans no reader can see; a crash after it
      // leaves stale extras no reader can see. Either way the visible state
      // is consistent. Reclaim runs after the write is durable, because a
      // failure to collect garbage must not fail a write that already landed.
      await Promise.all(blobWrites.map(w => store.put(w.path, w.bytes)))
      await writeManifest(nsSlug, m)

      pending = await reclaim(nsSlug, m, previousBlobs, store)
    } else {
      pending = await reclaimPending(nsSlug, store)
    }

    return {
      namespace,
      base: manifestHash(hashesFrom(m)),
      erasure: await store.erasure(),
      reclaimPending: pending,
      accepted,
      // A key listed in both deletions and entries is projected as a delete
      // then re-added; reporting it as deleted too would tell a client
      // mirroring `deleted` to drop an entry this response says it stored.
      deleted: deleted.filter(k => !(k in m.entries)),
      skipped,
    }
  })
}

/** Reclaim state per store instance, so a swapped test store starts clean. */
const pendingReclaims = new WeakMap<BlobStore, Set<string>>()

function pendingFor(store: BlobStore): Set<string> {
  let set = pendingReclaims.get(store)
  if (!set) {
    set = new Set()
    pendingReclaims.set(store, set)
  }
  return set
}

function reasonName(err: unknown): string {
  return (err as Error)?.constructor?.name ?? 'unknown'
}

function encodeMarker(paths: string[]): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ paths }))
}

/** True when `path` is a ciphertext blob path inside `nsSlug`'s blob dir. */
function isBlobPathFor(nsSlug: string, path: string): boolean {
  const prefix = blobPrefix(nsSlug)
  return path.startsWith(prefix) && /^[0-9a-f]{64}$/.test(path.slice(prefix.length))
}

/**
 * Read a namespace's pending-reclaim marker. Never throws. A store read error
 * reports `exists: true`, no paths, and the error itself, so a retry sweeps
 * the namespace again instead of treating it as clean and never rewrites the
 * marker with a shorter path list it could not read. Paths outside this
 * namespace's blob dir are ignored, so a damaged marker can never point a
 * delete elsewhere.
 */
async function readReclaimMarker(
  nsSlug: string,
  store: BlobStore,
): Promise<{ exists: boolean; paths: string[]; error: unknown }> {
  let raw: Uint8Array | null
  try {
    raw = await store.get(reclaimPath(nsSlug))
  } catch (err) {
    return { exists: true, paths: [], error: err }
  }
  if (!raw) return { exists: false, paths: [], error: null }
  try {
    const parsed = JSON.parse(new TextDecoder().decode(raw)) as { paths?: unknown }
    const paths = Array.isArray(parsed?.paths)
      ? parsed.paths.filter((p): p is string => typeof p === 'string' && isBlobPathFor(nsSlug, p))
      : []
    return { exists: true, paths, error: null }
  } catch {
    return { exists: true, paths: [], error: null }
  }
}

/** Whether the holder should be told that reclaim is still pending. */
async function reclaimPending(nsSlug: string, store: BlobStore): Promise<boolean> {
  if (pendingFor(store).has(nsSlug)) return true
  try {
    return (await store.get(reclaimPath(nsSlug))) !== null
  } catch {
    return true
  }
}

/**
 * Purge ciphertext no visible manifest names.
 *
 * Two blob passes plus manifest history. The first deletes the blob paths
 * the previous manifest named that the new manifest dropped - on a re-key,
 * every old-key blob - plus any paths an earlier failed reclaim recorded in
 * the pending-reclaim marker. That pass needs no listing, so a store whose
 * list is denied or broken still loses the superseded ciphertext. The second
 * sweeps the namespace's blob directory against the live hash set for
 * orphans no manifest ever named: a write that died before publishing, or a
 * delete whose collection failed on an earlier request. Finally the store
 * prunes old versions of the manifest itself, keeping the newly written one,
 * so a versioned backend does not keep old entry keys and hashes.
 *
 * Never throws. This runs after the write is durable and collects garbage
 * already invisible to every reader, so a store hiccup here must not turn a
 * landed write into a failure. One failed delete does not stop the rest. On
 * failure it writes `ns/<slug>/reclaim.json` with the paths still to delete
 * and returns true, so the holder sees `reclaimPending` and a retry worker
 * can finish the purge without another write. Returns false when no purge
 * work remains. Single-instance only, like the lock it runs under.
 */
async function reclaim(
  nsSlug: string,
  m: Manifest,
  previous: ReadonlySet<string>,
  store: BlobStore,
): Promise<boolean> {
  try {
    const live = new Set<string>()
    for (const meta of Object.values(m.entries)) live.add(blobPath(nsSlug, meta.hash))
    const marker = await readReclaimMarker(nsSlug, store)
    const doomed = new Set<string>()
    for (const p of previous) if (!live.has(p)) doomed.add(p)
    for (const p of marker.paths) if (!live.has(p)) doomed.add(p)
    let listFailure: unknown = null
    try {
      for (const p of await store.list(blobPrefix(nsSlug))) if (!live.has(p)) doomed.add(p)
    } catch (err) {
      listFailure = err
    }
    let deleteFailure: unknown = null
    const failedPaths: string[] = []
    await Promise.all(
      [...doomed].map(async p => {
        try {
          await store.delete(p)
        } catch (err) {
          deleteFailure ??= err
          failedPaths.push(p)
        }
      }),
    )
    let manifestFailure: unknown = null
    try {
      await store.pruneHistory(manifestPath(nsSlug))
    } catch (err) {
      manifestFailure = err
    }
    const failure = deleteFailure ?? listFailure ?? manifestFailure ?? marker.error
    if (!failure) {
      let markerFailure: unknown = null
      if (marker.exists) {
        try {
          await store.delete(reclaimPath(nsSlug))
        } catch (err) {
          markerFailure = err
        }
      }
      if (!markerFailure) {
        pendingFor(store).delete(nsSlug)
        return false
      }
      pendingFor(store).add(nsSlug)
      logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(markerFailure) })
      return true
    }
    // Remember the paths that still need deletion so the retry worker can
    // finish the purge later, including after a server restart. An empty
    // list is still a marker: a list or manifest-history failure has no path
    // to record, and the retry must run again. When the old marker could not
    // be read, leave it intact: overwriting it could drop paths it records.
    pendingFor(store).add(nsSlug)
    if (!marker.error) {
      try {
        await store.put(reclaimPath(nsSlug), encodeMarker(failedPaths.sort()))
      } catch (err) {
        logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(err) })
      }
    }
    // The slug is what makes this actionable: without it an operator only
    // knows collection failed somewhere. It is already every storage path's
    // own directory name, so it discloses nothing a reader of the store lacks.
    logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(failure) })
    return true
  } catch (err) {
    pendingFor(store).add(nsSlug)
    logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(err) })
    return true
  }
}

/** Retry one namespace's failed reclaim under its write lock. */
async function retryReclaim(nsSlug: string, store: BlobStore): Promise<void> {
  await withLock(`ns:${nsSlug}`, async () => {
    const marker = await readReclaimMarker(nsSlug, store)
    if (!marker.exists && !pendingFor(store).has(nsSlug)) return
    let m: Manifest | null
    try {
      m = await readManifest(nsSlug)
    } catch (err) {
      pendingFor(store).add(nsSlug)
      logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(err) })
      return
    }
    if (m === null) {
      // Never purge without a live manifest: without one there is no proof
      // which blobs are in use.
      pendingFor(store).add(nsSlug)
      logEvent({ event: 'reclaim_failed', nsSlug, reason: 'NoManifest' })
      return
    }
    await reclaim(nsSlug, m, new Set(), store)
  })
}

/**
 * Retry a namespace's pending reclaim when an authorized request touches it.
 * The startup sweep finds markers through the store's list, so a store that
 * refuses to list after a restart leaves a marker the sweep cannot see. This
 * reads the marker path directly and is a no-op when no marker exists. Never
 * throws: a failed retry keeps the marker for the next attempt.
 */
export async function retryReclaimForNamespace(namespace: string): Promise<void> {
  let store: BlobStore | null = null
  let nsSlug = '*'
  try {
    store = getStore()
    nsSlug = namespaceSlug(namespace)
    await retryReclaim(nsSlug, store)
  } catch (err) {
    if (store) pendingFor(store).add(nsSlug)
    logEvent({ event: 'reclaim_failed', nsSlug, reason: reasonName(err) })
  }
}

/** Slugs that hold a reclaim marker, found through the store's list. */
async function findPendingReclaims(store: BlobStore): Promise<string[]> {
  const slugs = new Set<string>()
  const seen = new Set<string>()
  for (const p of await store.list('ns/')) {
    const direct = /^ns\/([0-9a-f]{64})\/reclaim\.json$/.exec(p)
    if (direct) {
      slugs.add(direct[1]!)
      continue
    }
    const dir = /^ns\/([0-9a-f]{64})\/?$/.exec(p)
    if (!dir) continue
    const slug = dir[1]!
    if (seen.has(slug)) continue
    seen.add(slug)
    // The filesystem list is one directory deep: look inside each namespace
    // for the marker. S3 already returned every key in the loop above.
    const files = await store.list(`ns/${slug}/`)
    if (files.includes(reclaimPath(slug))) slugs.add(slug)
  }
  return [...slugs]
}

let retryInFlight: Promise<void> | null = null

/**
 * Retry every failed reclaim recorded in the store or still pending in this
 * process. The server calls this at startup and on a timer, so old ciphertext
 * is purged even when no later write happens. Never throws: a failed retry
 * leaves its marker for the next pass and logs `reclaim_failed`.
 */
export function retryPendingReclaims(): Promise<void> {
  if (retryInFlight) return retryInFlight
  retryInFlight = (async () => {
    try {
      const store = getStore()
      const slugs = new Set(pendingFor(store))
      try {
        for (const slug of await findPendingReclaims(store)) slugs.add(slug)
      } catch (err) {
        logEvent({ event: 'reclaim_scan_failed', nsSlug: '*', reason: reasonName(err) })
      }
      for (const slug of slugs) {
        try {
          await retryReclaim(slug, store)
        } catch (err) {
          pendingFor(store).add(slug)
          logEvent({ event: 'reclaim_failed', nsSlug: slug, reason: reasonName(err) })
        }
      }
    } catch (err) {
      logEvent({ event: 'reclaim_scan_failed', nsSlug: '*', reason: reasonName(err) })
    } finally {
      retryInFlight = null
    }
  })()
  return retryInFlight
}

/**
 * One operational log line - not a request refusal. The field set is fixed
 * and small on purpose: on a crypto-blind server the space of things that
 * must never appear in a log (entry keys, raw namespaces, ciphertext, tokens)
 * is open-ended, so a fixed shape is the only safe one. The slug is a sha256
 * of a namespace, already the directory name anyone reading the store sees.
 */
function logEvent(fields: { event: string; nsSlug: string; reason: string }): void {
  logJsonLine(fields)
}

/** sha256:<hex> of raw ciphertext bytes - over ciphertext only, never plaintext. */
function sha256Prefixed(bytes: Uint8Array): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

/**
 * Decode base64 without a re-encode validation pass. Accepts exactly what
 * the old decode-then-re-encode check accepted: alphabet characters, then
 * any run of trailing '=' padding, with the last data char of a partial
 * group carrying no bits the decoder would silently drop.
 */
function decodeBase64(b64: string): Uint8Array | null {
  const m = /^([A-Za-z0-9+/]*)=*$/.exec(b64)
  if (!m) return null
  const body = m[1]!
  const rem = body.length % 4
  if (rem === 1) return null
  if (rem === 2 && B64_ALPHABET.indexOf(body[body.length - 1]!) % 16 !== 0) return null
  if (rem === 3 && B64_ALPHABET.indexOf(body[body.length - 1]!) % 4 !== 0) return null
  try {
    return new Uint8Array(Buffer.from(b64, 'base64'))
  } catch {
    return null
  }
}
