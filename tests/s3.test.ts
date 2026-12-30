/**
 * S3 adapter tests (src/server/store/s3.ts).
 *
 * No bucket and no socket: the constructor checks run on settings alone, and
 * get(), put(), delete() and list() run against a fake client. The point of
 * get() is the split between "the object is not there" (null) and "the store
 * is broken" (throw), so each way Bun can report a missing object gets its own
 * case, plus the exists() fallback in both directions. put() and delete() are
 * checked on what they send to the client, and on the error they let through.
 * list() is checked on an empty page, on a truncated page that needs the
 * continuation token, on a truncated page that carries no token, and on a
 * page cap that stops a bucket which never stops truncating.
 */

import { describe, expect, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { getManifest, retryPendingReclaims, upsert } from '../src/server/signet.ts'
import {
  blobPath,
  getStore,
  manifestPath,
  reclaimPath,
  setStore,
} from '../src/server/store/blob.ts'
import { S3BlobStore, signS3Request } from '../src/server/store/s3.ts'
import { identity } from './setup.ts'

const settings = {
  bucket: 'signets',
  endpoint: '',
  region: 'auto',
  accessKeyId: 'test-key',
  secretAccessKey: 'test-secret',
}

const VERSIONING_ENABLED =
  '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
const VERSIONING_SUSPENDED =
  '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>'
const VERSIONING_OFF = '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>'

type FetchCall = { url: string; method: string; headers: Record<string, string> }

/** A fetch stub that records each signed REST call and answers with `handler`. */
function fakeFetch(handler: (call: FetchCall) => Response | Promise<Response>) {
  const calls: FetchCall[] = []
  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    const call: FetchCall = {
      url,
      method: init?.method ?? 'GET',
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
    }
    calls.push(call)
    return handler(call)
  }
  return { fetchImpl, calls }
}

/** A client whose methods fail if the versioned delete path calls them. */
function refusingClient() {
  const simpleDeletes: string[] = []
  const client = {
    file: () => {
      throw new Error('unexpected file()')
    },
    write: async () => {
      throw new Error('unexpected write()')
    },
    list: async () => {
      throw new Error('unexpected list()')
    },
    delete: async (path: string) => {
      simpleDeletes.push(path)
    },
  } as unknown as Bun.S3Client
  return { client, simpleDeletes }
}

type FakeFile = {
  bytes: () => Promise<Uint8Array>
  exists: () => Promise<boolean>
}

/** A store whose client hands back `file` for every path. */
function storeWith(file: FakeFile): S3BlobStore {
  const client = { file: () => file } as unknown as Bun.S3Client
  return new S3BlobStore(settings, client)
}

/** A file whose read fails with `err`; `exists` is set per test. */
function failing(err: unknown, exists: () => Promise<boolean>): FakeFile {
  return { bytes: async () => Promise.reject(err), exists }
}

type WriteCall = { path: string; bytes: Uint8Array; type: string }

/** A store whose client records writes and deletes instead of sending them. */
function recordingStore() {
  const writes: WriteCall[] = []
  const deletes: string[] = []
  const client = {
    file: () => {
      throw new Error('put() and delete() must not call file()')
    },
    write: async (path: string, bytes: Uint8Array, opts: { type: string }) => {
      writes.push({ path, bytes, type: opts.type })
    },
    delete: async (path: string) => {
      deletes.push(path)
    },
  } as unknown as Bun.S3Client
  const { fetchImpl } = fakeFetch(() => new Response(VERSIONING_OFF))
  return { store: new S3BlobStore(settings, client, { fetch: fetchImpl }), writes, deletes }
}

describe('constructor checks', () => {
  test('refuses a missing bucket', () => {
    expect(() => new S3BlobStore({ ...settings, bucket: '' })).toThrow(
      'STORE=s3 requires S3_BUCKET',
    )
  })

  test('refuses a missing access key', () => {
    expect(() => new S3BlobStore({ ...settings, accessKeyId: '' })).toThrow(
      'STORE=s3 requires S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY',
    )
  })

  test('refuses a missing secret key', () => {
    expect(() => new S3BlobStore({ ...settings, secretAccessKey: '' })).toThrow(
      'STORE=s3 requires S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY',
    )
  })
})

describe('get()', () => {
  test('returns the object bytes as a Uint8Array', async () => {
    const store = storeWith({
      bytes: async () => new Uint8Array([1, 2, 3]),
      exists: async () => true,
    })
    const got = await store.get('ns/x/manifest.json')
    expect(got).toBeInstanceOf(Uint8Array)
    expect([...(got ?? [])]).toEqual([1, 2, 3])
  })

  test('a NoSuchKey code means missing, not an error', async () => {
    const err = Object.assign(new Error('nope'), { code: 'NoSuchKey' })
    const store = storeWith(failing(err, async () => true))
    expect(await store.get('ns/x/manifest.json')).toBeNull()
  })

  test('a NoSuchKey name means missing', async () => {
    const err = Object.assign(new Error('nope'), { name: 'NoSuchKey' })
    const store = storeWith(failing(err, async () => true))
    expect(await store.get('ns/x/manifest.json')).toBeNull()
  })

  test('a 404 status means missing, without an exists() call', async () => {
    const err = Object.assign(new Error('nope'), { status: 404 })
    const store = storeWith(
      failing(err, async () => {
        throw new Error('exists() must not run for a 404')
      }),
    )
    expect(await store.get('ns/x/manifest.json')).toBeNull()
  })

  test('a $status 404 means missing', async () => {
    const err = Object.assign(new Error('nope'), { $status: 404 })
    const store = storeWith(failing(err, async () => true))
    expect(await store.get('ns/x/manifest.json')).toBeNull()
  })

  test('another error with no object present means missing', async () => {
    const err = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
    const store = storeWith(failing(err, async () => false))
    expect(await store.get('ns/x/manifest.json')).toBeNull()
  })

  test('another error with the object present is rethrown', async () => {
    const err = Object.assign(new Error('access denied'), { code: 'AccessDenied' })
    const store = storeWith(failing(err, async () => true))
    await expect(store.get('ns/x/manifest.json')).rejects.toBe(err)
  })

  test('an exists() failure rethrows the original error, not a null', async () => {
    const err = Object.assign(new Error('access denied'), { code: 'AccessDenied' })
    const store = storeWith(
      failing(err, async () => {
        throw new Error('exists() failed')
      }),
    )
    await expect(store.get('ns/x/manifest.json')).rejects.toBe(err)
  })
})

describe('put()', () => {
  test('writes the bytes to the path as an octet stream', async () => {
    const { store, writes } = recordingStore()
    const bytes = new Uint8Array([9, 8, 7])
    await store.put('ns/x/manifest.json', bytes)
    expect(writes.length).toBe(1)
    expect(writes[0]?.path).toBe('ns/x/manifest.json')
    expect([...(writes[0]?.bytes ?? [])]).toEqual([9, 8, 7])
    expect(writes[0]?.type).toBe('application/octet-stream')
  })

  test('passes a write error to the caller', async () => {
    const err = Object.assign(new Error('access denied'), { code: 'AccessDenied' })
    const client = {
      write: async () => Promise.reject(err),
    } as unknown as Bun.S3Client
    const store = new S3BlobStore(settings, client)
    await expect(store.put('ns/x/manifest.json', new Uint8Array([1]))).rejects.toBe(err)
  })
})

describe('delete()', () => {
  test('deletes the given path', async () => {
    const { store, deletes } = recordingStore()
    await store.delete('ns/x/manifest.json')
    expect(deletes).toEqual(['ns/x/manifest.json'])
  })

  test('passes a delete error to the caller', async () => {
    const err = Object.assign(new Error('access denied'), { code: 'AccessDenied' })
    const client = {
      delete: async () => Promise.reject(err),
    } as unknown as Bun.S3Client
    const { fetchImpl } = fakeFetch(() => new Response(VERSIONING_OFF))
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await expect(store.delete('ns/x/manifest.json')).rejects.toBe(err)
  })
})

type FakePage = {
  contents?: { key?: string }[]
  isTruncated?: boolean
  nextContinuationToken?: string
}

/** A store whose client returns `pages` in order and records each call. */
function listStore(pages: FakePage[]) {
  const calls: { prefix: string; continuationToken?: string }[] = []
  const client = {
    list: async (opts: { prefix: string; continuationToken?: string }) => {
      calls.push(opts)
      const page = pages[calls.length - 1]
      if (!page) throw new Error('list() asked for more pages than the fake has')
      return page
    },
  } as unknown as Bun.S3Client
  return { store: new S3BlobStore(settings, client), calls }
}

describe('list()', () => {
  test('returns the keys under the prefix and skips entries with no key', async () => {
    const { store, calls } = listStore([
      { contents: [{ key: 'ns/x/a' }, {}, { key: 'ns/x/b' }], isTruncated: false },
    ])
    expect(await store.list('ns/x')).toEqual(['ns/x/a', 'ns/x/b'])
    expect(calls).toEqual([{ prefix: 'ns/x', continuationToken: undefined }])
  })

  test('an empty page returns no keys', async () => {
    const { store } = listStore([{}])
    expect(await store.list('ns/x')).toEqual([])
  })

  test('a truncated page fetches the next page with the continuation token', async () => {
    const { store, calls } = listStore([
      { contents: [{ key: 'ns/x/a' }], isTruncated: true, nextContinuationToken: 'tok-1' },
      { contents: [{ key: 'ns/x/b' }], isTruncated: false },
    ])
    expect(await store.list('ns/x')).toEqual(['ns/x/a', 'ns/x/b'])
    expect(calls).toEqual([
      { prefix: 'ns/x', continuationToken: undefined },
      { prefix: 'ns/x', continuationToken: 'tok-1' },
    ])
  })

  test('a truncated page with no token stops the walk', async () => {
    const { store, calls } = listStore([
      { contents: [{ key: 'ns/x/a' }], isTruncated: true },
      { contents: [{ key: 'ns/x/b' }], isTruncated: false },
    ])
    expect(await store.list('ns/x')).toEqual(['ns/x/a'])
    expect(calls.length).toBe(1)
  })

  test('a page that always truncates fails after 1000 pages', async () => {
    let calls = 0
    const client = {
      list: async () => {
        calls++
        // The store must stop on its own; this guard keeps a regression from
        // hanging the suite forever.
        if (calls > 1000) throw new Error('list() went past the page cap')
        return {
          contents: [{ key: `ns/x/${calls}` }],
          isTruncated: true,
          nextContinuationToken: `tok-${calls}`,
        }
      },
    } as unknown as Bun.S3Client
    const store = new S3BlobStore(settings, client)
    await expect(store.list('ns/x')).rejects.toThrow('exceeded 1000 pages')
    expect(calls).toBe(1000)
  })
})

describe('erasure()', () => {
  const noClient = {} as Bun.S3Client

  test('reports retains when bucket versioning is enabled', async () => {
    const { fetchImpl, calls } = fakeFetch(() => new Response(VERSIONING_ENABLED))
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
    expect(calls.length).toBe(1)
    expect(calls[0]?.method).toBe('GET')
    expect(calls[0]?.url).toBe('https://signets.s3.auto.amazonaws.com/?versioning=')
    expect(
      calls[0]?.headers.authorization?.startsWith('AWS4-HMAC-SHA256 Credential=test-key/'),
    ).toBe(true)
  })

  test('reports retains when bucket versioning is suspended', async () => {
    const { fetchImpl } = fakeFetch(() => new Response(VERSIONING_SUSPENDED))
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
  })

  test('reports erases when the bucket has no versioning status', async () => {
    const { fetchImpl } = fakeFetch(() => new Response(VERSIONING_OFF))
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('erases')
  })

  test('reports retains when the versioning probe is refused', async () => {
    const { fetchImpl } = fakeFetch(() => new Response('denied', { status: 403 }))
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
  })

  test('reports retains when the versioning probe cannot connect', async () => {
    const { fetchImpl } = fakeFetch(() => {
      throw new Error('connect failed')
    })
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
  })

  test('reports retains on a 200 response that is not a versioning configuration', async () => {
    const { fetchImpl } = fakeFetch(() => new Response('<html>gateway page</html>'))
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
  })

  test('reports retains on an unrecognized versioning status', async () => {
    const { fetchImpl } = fakeFetch(
      () =>
        new Response('<VersioningConfiguration><Status>Paused</Status></VersioningConfiguration>'),
    )
    const store = new S3BlobStore(settings, noClient, { fetch: fetchImpl })
    expect(await store.erasure()).toBe('retains')
  })

  test('caches the probe and asks again after the cache expires', async () => {
    let now = Date.UTC(2026, 0, 1)
    const { fetchImpl, calls } = fakeFetch(() => new Response(VERSIONING_OFF))
    const store = new S3BlobStore(settings, noClient, {
      fetch: fetchImpl,
      now: () => new Date(now),
    })
    expect(await store.erasure()).toBe('erases')
    expect(await store.erasure()).toBe('erases')
    expect(calls.length).toBe(1)
    now += 61_000
    expect(await store.erasure()).toBe('erases')
    expect(calls.length).toBe(2)
  })

  test('asks a custom endpoint path-style', async () => {
    const { fetchImpl, calls } = fakeFetch(() => new Response(VERSIONING_OFF))
    const store = new S3BlobStore({ ...settings, endpoint: 'https://s3.example.test' }, noClient, {
      fetch: fetchImpl,
    })
    expect(await store.erasure()).toBe('erases')
    expect(calls[0]?.url).toBe('https://s3.example.test/signets?versioning=')
  })
})

describe('signS3Request()', () => {
  test('matches the published AWS GET Bucket Lifecycle example', () => {
    const headers = signS3Request({
      method: 'GET',
      url: 'https://examplebucket.s3.amazonaws.com/?lifecycle=',
      region: 'us-east-1',
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      now: new Date(Date.UTC(2013, 4, 24)),
    })
    expect(headers.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,' +
        'SignedHeaders=host;x-amz-content-sha256;x-amz-date,' +
        'Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543',
    )
    expect(headers.host).toBe('examplebucket.s3.amazonaws.com')
    expect(headers['x-amz-date']).toBe('20130524T000000Z')
  })
})

describe('delete() on a versioned bucket', () => {
  function versionedFetch(rows: string, onDelete?: (versionId: string) => Response) {
    return fakeFetch(call => {
      const url = new URL(call.url)
      if (call.method === 'GET' && url.searchParams.has('versioning')) {
        return new Response(VERSIONING_ENABLED)
      }
      if (call.method === 'GET' && url.searchParams.has('versions')) {
        return new Response(rows)
      }
      if (call.method === 'DELETE') {
        return onDelete
          ? onDelete(url.searchParams.get('versionId') ?? '')
          : new Response(null, { status: 204 })
      }
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
  }

  test('removes every version and delete marker for the path only', async () => {
    const { client, simpleDeletes } = refusingClient()
    const { fetchImpl, calls } = versionedFetch(
      '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
        '<Version><Key>ns/x/blobs/aaa</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest></Version>' +
        '<Version><Key>ns/x/blobs/aaa</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest></Version>' +
        '<DeleteMarker><Key>ns/x/blobs/aaa</Key><VersionId>m1</VersionId></DeleteMarker>' +
        '<Version><Key>ns/x/blobs/aaab</Key><VersionId>other</VersionId><IsLatest>true</IsLatest></Version>' +
        '</ListVersionsResult>',
    )
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await store.delete('ns/x/blobs/aaa')
    expect(simpleDeletes).toEqual([])
    const deletes = calls.filter(c => c.method === 'DELETE')
    expect(deletes.map(c => new URL(c.url).searchParams.get('versionId')).sort()).toEqual([
      'm1',
      'v1',
      'v2',
    ])
    for (const d of deletes) expect(new URL(d.url).pathname).toBe('/ns/x/blobs/aaa')
    const listed = calls.find(
      c => c.method === 'GET' && new URL(c.url).searchParams.has('versions'),
    )
    expect(new URL(listed!.url).searchParams.get('prefix')).toBe('ns/x/blobs/aaa')
  })

  test('pages through the version list with both markers', async () => {
    const { client } = refusingClient()
    let listCalls = 0
    const { fetchImpl, calls } = fakeFetch(call => {
      const url = new URL(call.url)
      if (call.method === 'GET' && url.searchParams.has('versioning')) {
        return new Response(VERSIONING_ENABLED)
      }
      if (call.method === 'GET' && url.searchParams.has('versions')) {
        listCalls++
        if (listCalls === 1) {
          return new Response(
            '<ListVersionsResult><IsTruncated>true</IsTruncated>' +
              '<NextKeyMarker>ns/x/blobs/aaa</NextKeyMarker>' +
              '<NextVersionIdMarker>v3</NextVersionIdMarker>' +
              '<Version><Key>ns/x/blobs/aaa</Key><VersionId>v4</VersionId></Version>' +
              '</ListVersionsResult>',
          )
        }
        return new Response(
          '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
            '<Version><Key>ns/x/blobs/aaa</Key><VersionId>v3</VersionId></Version>' +
            '</ListVersionsResult>',
        )
      }
      if (call.method === 'DELETE') return new Response(null, { status: 204 })
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await store.delete('ns/x/blobs/aaa')
    const lists = calls.filter(
      c => c.method === 'GET' && new URL(c.url).searchParams.has('versions'),
    )
    expect(lists.length).toBe(2)
    expect(new URL(lists[1]!.url).searchParams.get('key-marker')).toBe('ns/x/blobs/aaa')
    expect(new URL(lists[1]!.url).searchParams.get('version-id-marker')).toBe('v3')
    const deleted = calls
      .filter(c => c.method === 'DELETE')
      .map(c => new URL(c.url).searchParams.get('versionId'))
      .sort()
    expect(deleted).toEqual(['v3', 'v4'])
  })

  test('purges versions when versioning is suspended', async () => {
    const { client, simpleDeletes } = refusingClient()
    const { fetchImpl, calls } = fakeFetch(call => {
      const url = new URL(call.url)
      if (url.searchParams.has('versioning')) return new Response(VERSIONING_SUSPENDED)
      if (url.searchParams.has('versions')) {
        return new Response(
          '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
            '<Version><Key>ns/x/a</Key><VersionId>null</VersionId></Version>' +
            '</ListVersionsResult>',
        )
      }
      if (call.method === 'DELETE') return new Response(null, { status: 204 })
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await store.delete('ns/x/a')
    expect(simpleDeletes).toEqual([])
    expect(
      calls
        .filter(c => c.method === 'DELETE')
        .map(c => new URL(c.url).searchParams.get('versionId')),
    ).toEqual(['null'])
  })

  test('tries the remaining versions, then passes a delete failure to the caller', async () => {
    const { client } = refusingClient()
    let attempts = 0
    const { fetchImpl } = versionedFetch(
      '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
        '<Version><Key>ns/x/a</Key><VersionId>v2</VersionId></Version>' +
        '<Version><Key>ns/x/a</Key><VersionId>v1</VersionId></Version>' +
        '</ListVersionsResult>',
      () => {
        attempts++
        return new Response('denied', { status: 403 })
      },
    )
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await expect(store.delete('ns/x/a')).rejects.toThrow('s3 delete version failed: HTTP 403')
    expect(attempts).toBe(2)
  })

  test('does not throw or mis-match on an out-of-range XML entity in a key', async () => {
    const { client } = refusingClient()
    const { fetchImpl, calls } = versionedFetch(
      '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
        '<Version><Key>ns/x/a&#x110000;</Key><VersionId>other</VersionId></Version>' +
        '<Version><Key>ns/x/a</Key><VersionId>v1</VersionId></Version>' +
        '</ListVersionsResult>',
    )
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await store.delete('ns/x/a')
    expect(
      calls
        .filter(c => c.method === 'DELETE')
        .map(c => new URL(c.url).searchParams.get('versionId')),
    ).toEqual(['v1'])
  })

  test('fails without a plain delete when the bucket refuses to list versions', async () => {
    const { client, simpleDeletes } = refusingClient()
    const { fetchImpl } = fakeFetch(call => {
      const url = new URL(call.url)
      if (url.searchParams.has('versioning')) return new Response(VERSIONING_ENABLED)
      if (url.searchParams.has('versions')) return new Response('denied', { status: 403 })
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await expect(store.delete('ns/x/a')).rejects.toThrow('s3 list versions failed: HTTP 403')
    expect(simpleDeletes).toEqual([])
  })
})

describe('pruneHistory() on a versioned bucket', () => {
  const MANIFEST = 'ns/x/manifest.json'
  const rows =
    '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
    `<Version><Key>${MANIFEST}</Key><VersionId>v3</VersionId><IsLatest>true</IsLatest></Version>` +
    `<Version><Key>${MANIFEST}</Key><VersionId>v2</VersionId><IsLatest>false</IsLatest></Version>` +
    `<DeleteMarker><Key>${MANIFEST}</Key><VersionId>m1</VersionId><IsLatest>false</IsLatest></DeleteMarker>` +
    `<Version><Key>${MANIFEST}2</Key><VersionId>other</VersionId><IsLatest>true</IsLatest></Version>` +
    '</ListVersionsResult>'

  test('removes old versions and delete markers, and keeps the latest', async () => {
    const { client, simpleDeletes } = refusingClient()
    const { fetchImpl, calls } = fakeFetch(call => {
      const url = new URL(call.url)
      if (url.searchParams.has('versioning')) return new Response(VERSIONING_ENABLED)
      if (url.searchParams.has('versions')) return new Response(rows)
      if (call.method === 'DELETE') return new Response(null, { status: 204 })
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await store.pruneHistory(MANIFEST)
    expect(simpleDeletes).toEqual([])
    const deletes = calls.filter(c => c.method === 'DELETE')
    expect(deletes.map(c => new URL(c.url).searchParams.get('versionId')).sort()).toEqual([
      'm1',
      'v2',
    ])
    for (const d of deletes) expect(new URL(d.url).pathname).toBe(`/${MANIFEST}`)
    const listed = calls.find(c => new URL(c.url).searchParams.has('versions'))
    expect(new URL(listed!.url).searchParams.get('prefix')).toBe(MANIFEST)
  })

  test('does nothing when versioning is off or the state is unknown', async () => {
    for (const probe of [VERSIONING_OFF, null]) {
      const { client, simpleDeletes } = refusingClient()
      const { fetchImpl, calls } = fakeFetch(() =>
        probe === null ? new Response('denied', { status: 403 }) : new Response(probe),
      )
      const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
      await store.pruneHistory(MANIFEST)
      expect(simpleDeletes).toEqual([])
      expect(calls.some(c => c.method === 'DELETE')).toBe(false)
      expect(calls.some(c => new URL(c.url).searchParams.has('versions'))).toBe(false)
    }
  })

  test('fails without a plain delete when the bucket refuses to list versions', async () => {
    const { client, simpleDeletes } = refusingClient()
    const { fetchImpl } = fakeFetch(call => {
      const url = new URL(call.url)
      if (url.searchParams.has('versioning')) return new Response(VERSIONING_SUSPENDED)
      if (url.searchParams.has('versions')) return new Response('denied', { status: 403 })
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await expect(store.pruneHistory(MANIFEST)).rejects.toThrow('s3 list versions failed: HTTP 403')
    expect(simpleDeletes).toEqual([])
  })

  test('refuses to guess the current version when none is marked latest', async () => {
    const { client } = refusingClient()
    const { fetchImpl, calls } = fakeFetch(call => {
      const url = new URL(call.url)
      if (url.searchParams.has('versioning')) return new Response(VERSIONING_ENABLED)
      if (url.searchParams.has('versions')) {
        return new Response(
          '<ListVersionsResult><IsTruncated>false</IsTruncated>' +
            `<Version><Key>${MANIFEST}</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest></Version>` +
            '</ListVersionsResult>',
        )
      }
      throw new Error(`unexpected ${call.method} ${call.url}`)
    })
    const store = new S3BlobStore(settings, client, { fetch: fetchImpl })
    await expect(store.pruneHistory(MANIFEST)).rejects.toThrow('s3 has no current version')
    expect(calls.some(c => c.method === 'DELETE')).toBe(false)
  })
})

type FakeVersion = { id: string; bytes?: Uint8Array; deleteMarker?: boolean }

/** A small in-memory S3 bucket that keeps every version, newest first per key. */
function versionedBucket() {
  let nextId = 0
  const versions = new Map<string, FakeVersion[]>()
  const simpleDeletes: string[] = []
  const client = {
    file: (path: string) => ({
      bytes: async () => {
        const latest = versions.get(path)?.[0]
        if (!latest || latest.deleteMarker) {
          throw Object.assign(new Error('missing'), { code: 'NoSuchKey' })
        }
        return latest.bytes ?? new Uint8Array()
      },
      exists: async () => {
        const latest = versions.get(path)?.[0]
        return Boolean(latest && !latest.deleteMarker)
      },
    }),
    write: async (path: string, bytes: Uint8Array) => {
      const list = versions.get(path) ?? []
      list.unshift({ id: `v${++nextId}`, bytes })
      versions.set(path, list)
    },
    delete: async (path: string) => {
      simpleDeletes.push(path)
      const list = versions.get(path) ?? []
      list.unshift({ id: `d${++nextId}`, deleteMarker: true })
      versions.set(path, list)
    },
    list: async ({ prefix }: { prefix: string }) => ({
      contents: [...versions.entries()]
        .filter(([key, list]) => key.startsWith(prefix) && list[0] && !list[0].deleteMarker)
        .map(([key]) => ({ key })),
      isTruncated: false,
    }),
  } as unknown as Bun.S3Client

  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    const u = new URL(url)
    const method = init?.method ?? 'GET'
    if (method === 'GET' && u.searchParams.has('versioning')) {
      return new Response(VERSIONING_ENABLED)
    }
    if (method === 'GET' && u.searchParams.has('versions')) {
      const prefix = u.searchParams.get('prefix') ?? ''
      const rows: string[] = []
      for (const [key, list] of versions) {
        if (!key.startsWith(prefix)) continue
        list.forEach((v, i) => {
          const tag = v.deleteMarker ? 'DeleteMarker' : 'Version'
          rows.push(
            `<${tag}><Key>${key}</Key><VersionId>${v.id}</VersionId><IsLatest>${i === 0}</IsLatest></${tag}>`,
          )
        })
      }
      return new Response(
        `<ListVersionsResult><IsTruncated>false</IsTruncated>${rows.join('')}</ListVersionsResult>`,
      )
    }
    if (method === 'DELETE' && u.searchParams.has('versionId')) {
      const key = decodeURIComponent(u.pathname.slice(1))
      const id = u.searchParams.get('versionId')
      const list = versions.get(key)
      const index = list ? list.findIndex(v => v.id === id) : -1
      if (list && index >= 0) list.splice(index, 1)
      return new Response(null, { status: 204 })
    }
    throw new Error(`unexpected ${method} ${url}`)
  }
  return { client, fetchImpl, versions, simpleDeletes }
}

describe('reclaim through a versioned S3 bucket', () => {
  test('deletes every version of a superseded blob and reports retains', async () => {
    const bucket = versionedBucket()
    const real = getStore()
    const store = new S3BlobStore(settings, bucket.client, { fetch: bucket.fetchImpl })
    setStore(store)
    try {
      const id = identity('s3-versioned-purge')
      const nsSlug = createHash('sha256').update(id.namespace).digest('hex')
      const oldBlob = blobPath(
        nsSlug,
        `sha256:${createHash('sha256').update('old-a').digest('hex')}`,
      )
      const newBlob = blobPath(
        nsSlug,
        `sha256:${createHash('sha256').update('new-a').digest('hex')}`,
      )
      const b64 = (s: string) => Buffer.from(s).toString('base64')
      const first = await upsert(
        id.namespace,
        { entries: { 'memory/a.md': b64('old-a') } },
        '2026-01-01T00:00:00.000Z',
      )
      expect(first.erasure).toBe('retains')
      expect(bucket.versions.get(oldBlob)?.length).toBe(1)
      const second = await upsert(
        id.namespace,
        { entries: { 'memory/a.md': b64('new-a') } },
        '2026-01-01T00:00:01.000Z',
      )
      expect(second.erasure).toBe('retains')
      expect(bucket.simpleDeletes).toEqual([])
      expect(bucket.versions.get(oldBlob) ?? []).toEqual([])
      expect(bucket.versions.get(newBlob)?.length).toBe(1)
      // Old manifest versions keep old entry keys and hashes. Reclaim keeps
      // only the current manifest version.
      const manifestVersions = bucket.versions.get(manifestPath(nsSlug)) ?? []
      expect(manifestVersions.length).toBe(1)
      const current = JSON.parse(new TextDecoder().decode(manifestVersions[0]!.bytes)) as {
        entries: Record<string, { hash: string }>
      }
      expect(Object.keys(current.entries)).toEqual(['memory/a.md'])
      expect(current.entries['memory/a.md']!.hash).toBe(
        `sha256:${createHash('sha256').update('new-a').digest('hex')}`,
      )
    } finally {
      setStore(real)
    }
  })

  test('a denied version delete is marked and retried without another write', async () => {
    const bucket = versionedBucket()
    let denyDeletes = false
    const fetchImpl = async (url: string, init?: RequestInit) => {
      if (denyDeletes && (init?.method ?? 'GET') === 'DELETE') {
        return new Response('denied', { status: 403 })
      }
      return bucket.fetchImpl(url, init)
    }
    const real = getStore()
    const store = new S3BlobStore(settings, bucket.client, { fetch: fetchImpl })
    setStore(store)
    try {
      const id = identity('s3-versioned-retry')
      const nsSlug = createHash('sha256').update(id.namespace).digest('hex')
      const oldBlob = blobPath(
        nsSlug,
        `sha256:${createHash('sha256').update('old-a').digest('hex')}`,
      )
      const b64 = (s: string) => Buffer.from(s).toString('base64')
      await upsert(
        id.namespace,
        { entries: { 'memory/a.md': b64('old-a') } },
        '2026-01-01T00:00:00.000Z',
      )
      denyDeletes = true
      const failed = await upsert(
        id.namespace,
        { entries: { 'memory/a.md': b64('new-a') } },
        '2026-01-01T00:00:01.000Z',
      )
      expect(failed.erasure).toBe('retains')
      expect(failed.reclaimPending).toBe(true)
      expect(bucket.versions.get(oldBlob)?.length).toBe(1)
      expect(bucket.versions.get(reclaimPath(nsSlug))?.length).toBe(1)
      expect((await getManifest(id.namespace))?.reclaimPending).toBe(true)

      // The policy now allows deletes. A fresh store instance has no in-memory
      // pending state, as after a restart; the retry finds the marker in the
      // bucket and purges the old versions.
      denyDeletes = false
      setStore(new S3BlobStore(settings, bucket.client, { fetch: fetchImpl }))
      await retryPendingReclaims()
      expect(bucket.versions.get(oldBlob) ?? []).toEqual([])
      expect(bucket.versions.get(manifestPath(nsSlug))?.length).toBe(1)
      expect(bucket.versions.get(reclaimPath(nsSlug)) ?? []).toEqual([])
      expect((await getManifest(id.namespace))?.reclaimPending).toBe(false)
    } finally {
      setStore(real)
    }
  })
})
