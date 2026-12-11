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
import { S3BlobStore } from '../src/server/store/s3.ts'

const settings = {
  bucket: 'signets',
  endpoint: '',
  region: 'auto',
  accessKeyId: 'test-key',
  secretAccessKey: 'test-secret',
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
  return { store: new S3BlobStore(settings, client), writes, deletes }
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
    const store = new S3BlobStore(settings, client)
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
