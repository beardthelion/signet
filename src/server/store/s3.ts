/**
 * S3-compatible BlobStore adapter (Tigris, Cloudflare R2, AWS S3, minio).
 *
 * Uses Bun's built-in S3 client - no SDK dependency. Pair a PRIVATE bucket
 * with the crypto-blind server and the data at rest is ciphertext in a bucket
 * nobody can list publicly.
 *
 * Versioning changes what a delete means. A plain S3 delete on a versioned
 * bucket adds a delete marker and keeps every old version, so this adapter
 * asks the bucket for its versioning state and reports `erasure: retains`.
 * It then deletes every version of a purged path with signed REST calls,
 * because Bun's S3 client has no version API. It also prunes old versions
 * of a rewritten manifest, keeping the current version, so old entry keys
 * and hashes do not linger in bucket history. That cleanup needs
 * s3:GetBucketVersioning, s3:ListBucketVersions, and s3:DeleteObjectVersion.
 * A bucket with versioning off reports `erases`.
 */

import { createHash, createHmac } from 'node:crypto'
import type { BlobStore, Erasure } from './blob.ts'

type S3Settings = {
  bucket: string
  endpoint: string
  region: string
  accessKeyId: string
  secretAccessKey: string
}

type FetchLike = (url: string, init?: RequestInit) => Promise<Response>

type Versioning = 'enabled' | 'suspended' | 'disabled' | 'unknown'

/** Bound on list() pagination - see list(). */
const MAX_LIST_PAGES = 1000

/** How long a versioning probe is cached, in ms. */
const VERSIONING_TTL_MS = 60_000

/** SHA-256 of the empty body every GET and DELETE here sends. */
const EMPTY_PAYLOAD_HASH = createHash('sha256').update('').digest('hex')

export class S3BlobStore implements BlobStore {
  private readonly client: Bun.S3Client
  private readonly bucket: string
  private readonly region: string
  private readonly accessKeyId: string
  private readonly secretAccessKey: string
  private readonly endpoint: URL
  /** True when a custom endpoint is set: put the bucket in the path. */
  private readonly pathStyle: boolean
  private readonly request: FetchLike
  private readonly now: () => Date
  private versioningCache: { promise: Promise<Versioning>; expiresAt: number } | null = null

  /**
   * `client` is a test seam: the suite drives get(), put(), delete() and
   * list() with a fake, so no test needs a bucket or a socket. Production
   * callers pass settings only. `options` is a second test seam for the
   * signed REST calls (versioning probe and version deletes) and the clock.
   */
  constructor(
    s: S3Settings,
    client?: Bun.S3Client,
    options?: { fetch?: FetchLike; now?: () => Date },
  ) {
    if (!s.bucket) throw new Error('STORE=s3 requires S3_BUCKET')
    if (!s.accessKeyId || !s.secretAccessKey) {
      throw new Error('STORE=s3 requires S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY')
    }
    this.bucket = s.bucket
    this.region = s.region || 'auto'
    this.accessKeyId = s.accessKeyId
    this.secretAccessKey = s.secretAccessKey
    this.endpoint = s.endpoint
      ? new URL(s.endpoint)
      : new URL(`https://${s.bucket}.s3.${this.region}.amazonaws.com`)
    this.pathStyle = Boolean(s.endpoint)
    this.client =
      client ??
      new Bun.S3Client({
        accessKeyId: s.accessKeyId,
        secretAccessKey: s.secretAccessKey,
        bucket: s.bucket,
        region: this.region,
        endpoint: s.endpoint || undefined,
      })
    this.request = options?.fetch ?? ((url, init) => fetch(url, init))
    this.now = options?.now ?? (() => new Date())
  }

  async get(path: string): Promise<Uint8Array | null> {
    const file = this.client.file(path)
    try {
      const buf = await file.bytes()
      return new Uint8Array(buf)
    } catch (err) {
      // Bun throws on a missing object; treat "not found" as null. Classify
      // on the structured code/status the S3 error carries, not the message
      // text - message wording is not an API contract.
      const e = err as { code?: string; name?: string; status?: number } & Error
      const status = e?.status ?? (e as { $status?: number }).$status
      if (e?.code === 'NoSuchKey' || e?.name === 'NoSuchKey' || status === 404) {
        return null
      }
      // exists() is cheap and unambiguous for the genuinely-missing case.
      if (!(await file.exists().catch(() => true))) return null
      throw err
    }
  }

  async put(path: string, bytes: Uint8Array): Promise<void> {
    await this.client.write(path, bytes, { type: 'application/octet-stream' })
  }

  async delete(path: string): Promise<void> {
    const state = await this.versioning()
    if (state === 'enabled' || state === 'suspended') {
      // A plain delete would only add a delete marker and keep the bytes.
      // Remove every version instead. If the policy refuses this, the error
      // reaches reclaim, which logs it and tries again on the next write.
      await this.deleteVersions(path)
      return
    }
    await this.client.delete(path)
  }

  /**
   * Delete every old version of `path`, keeping the current manifest version.
   * A bucket with versioning off or an unreadable state does nothing: a plain
   * delete would remove the current object, and the state gives no proof of
   * which version is current.
   */
  async pruneHistory(path: string): Promise<void> {
    const state = await this.versioning()
    if (state !== 'enabled' && state !== 'suspended') return
    await this.deleteVersions(path, 'keep-latest')
  }

  /**
   * Whether a delete removes the bytes. Versioning enabled or suspended keeps
   * old versions, and an unreadable versioning state is treated the same way:
   * `retains` is the safe answer when the store cannot prove erasure.
   */
  async erasure(): Promise<Erasure> {
    return (await this.versioning()) === 'disabled' ? 'erases' : 'retains'
  }

  async list(prefix: string): Promise<string[]> {
    const out: string[] = []
    let token: string | undefined
    // Pagination is bounded: a bucket that never stops truncating is a
    // backend fault, not a reason to page forever (1000 pages at up to 1000
    // keys each still covers a million objects).
    for (let pages = 0; pages < MAX_LIST_PAGES; pages++) {
      const page = await this.client.list({ prefix, continuationToken: token })
      for (const o of page.contents ?? []) if (o.key) out.push(o.key)
      token = page.isTruncated ? page.nextContinuationToken : undefined
      if (!token) return out
    }
    throw new Error(`s3 list under prefix "${prefix}" exceeded ${MAX_LIST_PAGES} pages`)
  }

  describe(): string {
    return `s3:${this.bucket}`
  }

  /** Ask the bucket for its versioning state, cached for a short time. */
  private versioning(): Promise<Versioning> {
    const now = this.now().getTime()
    if (this.versioningCache && now < this.versioningCache.expiresAt) {
      return this.versioningCache.promise
    }
    const promise = this.probeVersioning()
    this.versioningCache = { promise, expiresAt: now + VERSIONING_TTL_MS }
    return promise
  }

  private async probeVersioning(): Promise<Versioning> {
    try {
      const res = await this.rest('GET', null, { versioning: '' })
      if (!res.ok) return 'unknown'
      const body = await res.text()
      const status = xmlTag(body, 'Status')
      if (status === 'Enabled') return 'enabled'
      if (status === 'Suspended') return 'suspended'
      // A bucket that never had versioning on answers with an empty
      // VersioningConfiguration. Anything else (a proxy page, a truncated
      // body) proves nothing, so it must not count as `disabled`.
      if (status === undefined && /<VersioningConfiguration[\s/>]/.test(body)) return 'disabled'
      return 'unknown'
    } catch {
      return 'unknown'
    }
  }

  /**
   * Delete every version and delete marker that names `path`, or with
   * `keep-latest` delete all but the current (IsLatest, non-marker) version.
   */
  private async deleteVersions(path: string, mode: 'all' | 'keep-latest' = 'all'): Promise<void> {
    const entries: { id: string; isLatest: boolean; deleteMarker: boolean }[] = []
    let keyMarker: string | undefined
    let versionMarker: string | undefined
    for (let pages = 0; ; pages++) {
      if (pages >= MAX_LIST_PAGES) {
        throw new Error(`s3 version list under "${path}" exceeded ${MAX_LIST_PAGES} pages`)
      }
      const query: Record<string, string> = { versions: '', prefix: path }
      if (keyMarker) query['key-marker'] = keyMarker
      if (versionMarker) query['version-id-marker'] = versionMarker
      const res = await this.rest('GET', null, query)
      if (!res.ok) throw new Error(`s3 list versions failed: HTTP ${res.status}`)
      const xml = await res.text()
      for (const block of xml.matchAll(/<(Version|DeleteMarker)>([\s\S]*?)<\/\1>/g)) {
        const body = block[2] ?? ''
        const key = xmlTag(body, 'Key')
        const id = xmlTag(body, 'VersionId')
        if (key !== path || id === undefined) continue
        entries.push({
          id,
          isLatest: xmlTag(body, 'IsLatest') === 'true',
          deleteMarker: block[1] === 'DeleteMarker',
        })
      }
      if (xmlTag(xml, 'IsTruncated') !== 'true') break
      const nextKey = xmlTag(xml, 'NextKeyMarker')
      const nextVersion = xmlTag(xml, 'NextVersionIdMarker')
      if (!nextKey && !nextVersion) break
      keyMarker = nextKey
      versionMarker = nextVersion
    }
    const ids = new Set(entries.map(e => e.id))
    if (mode === 'keep-latest') {
      if (entries.length === 0) return
      const current = entries.find(e => !e.deleteMarker && e.isLatest)
      // Without a marked current version, deleting could remove the live
      // manifest. Fail so reclaim logs it and the next write tries again.
      if (!current) throw new Error(`s3 has no current version for "${path}"`)
      ids.delete(current.id)
    }
    let failure: unknown = null
    for (const id of ids) {
      try {
        const res = await this.rest('DELETE', path, { versionId: id })
        if (!res.ok) throw new Error(`s3 delete version failed: HTTP ${res.status}`)
      } catch (err) {
        failure ??= err
      }
    }
    if (failure) throw failure
  }

  /** Build the request URL, with a canonical query string for signing. */
  private urlFor(key: string | null, query: Record<string, string>): URL {
    const url = new URL(this.endpoint.origin)
    let path = this.endpoint.pathname.replace(/\/+$/, '')
    if (this.pathStyle) path += `/${rfc3986(this.bucket)}`
    if (key !== null) path += `/${key.split('/').map(rfc3986).join('/')}`
    url.pathname = path === '' ? '/' : path
    url.search = canonicalQuery(query)
    return url
  }

  private async rest(
    method: 'GET' | 'DELETE',
    key: string | null,
    query: Record<string, string>,
  ): Promise<Response> {
    const url = this.urlFor(key, query).toString()
    const headers = signS3Request({
      method,
      url,
      region: this.region,
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      now: this.now(),
    })
    return this.request(url, { method, headers })
  }
}

/** RFC 3986 encoding: encodeURIComponent plus the characters it leaves alone. */
function rfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}

/** Canonical query string: sorted by encoded name, each name=value encoded. */
export function canonicalQuery(query: Record<string, string>): string {
  return Object.keys(query)
    .sort()
    .map(k => `${rfc3986(k)}=${rfc3986(query[k] ?? '')}`)
    .join('&')
}

export type SignS3RequestInput = {
  method: string
  url: string
  region: string
  accessKeyId: string
  secretAccessKey: string
  now?: Date
}

/**
 * AWS Signature Version 4 headers for an empty-body S3 request.
 *
 * Bun's S3 client cannot sign a versioning subresource or a version delete,
 * so those requests are signed here. The URL must already carry its canonical
 * query string (see canonicalQuery). Tested against AWS's published
 * GET Bucket Lifecycle example.
 */
export function signS3Request(input: SignS3RequestInput): Record<string, string> {
  const url = new URL(input.url)
  const stamp = (input.now ?? new Date())
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d{3}Z$/, 'Z')
  const date = stamp.slice(0, 8)
  const host = url.host
  const canonicalUri = url.pathname || '/'
  const query = url.search.startsWith('?') ? url.search.slice(1) : url.search
  const canonicalHeaders =
    `host:${host}\n` + `x-amz-content-sha256:${EMPTY_PAYLOAD_HASH}\n` + `x-amz-date:${stamp}\n`
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date'
  const canonicalRequest = [
    input.method.toUpperCase(),
    canonicalUri,
    query,
    canonicalHeaders,
    signedHeaders,
    EMPTY_PAYLOAD_HASH,
  ].join('\n')
  const scope = `${date}/${input.region}/s3/aws4_request`
  const stringToSign = ['AWS4-HMAC-SHA256', stamp, scope, sha256Hex(canonicalRequest)].join('\n')
  const signature = createHmac('sha256', signingKey(input.secretAccessKey, date, input.region))
    .update(stringToSign)
    .digest('hex')
  return {
    host,
    'x-amz-content-sha256': EMPTY_PAYLOAD_HASH,
    'x-amz-date': stamp,
    authorization:
      `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope},` +
      `SignedHeaders=${signedHeaders},Signature=${signature}`,
  }
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex')
}

function hmac(key: Buffer | string, value: string): Buffer {
  return createHmac('sha256', key).update(value).digest()
}

function signingKey(secretAccessKey: string, date: string, region: string): Buffer {
  const dateKey = hmac(`AWS4${secretAccessKey}`, date)
  const regionKey = hmac(dateKey, region)
  const serviceKey = hmac(regionKey, 's3')
  return hmac(serviceKey, 'aws4_request')
}

/** Read one simple XML element's text, or undefined when it is absent. */
function xmlTag(xml: string, name: string): string | undefined {
  const match = new RegExp(`<${name}>([\\s\\S]*?)</${name}>`).exec(xml)
  return match ? decodeXml(match[1] ?? '') : undefined
}

function decodeXml(value: string): string {
  return value.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (raw, entity: string) => {
    if (entity === 'amp') return '&'
    if (entity === 'lt') return '<'
    if (entity === 'gt') return '>'
    if (entity === 'quot') return '"'
    if (entity === 'apos') return "'"
    const code = entity.startsWith('#x')
      ? Number.parseInt(entity.slice(2), 16)
      : Number.parseInt(entity.slice(1), 10)
    // Out-of-range code points must not throw, and must not decode to '' -
    // that would turn another key into the path being deleted. Keep the raw
    // entity so the decoded text never matches a real key.
    return Number.isInteger(code) && code >= 0 && code <= 0x10ffff
      ? String.fromCodePoint(code)
      : raw
  })
}
