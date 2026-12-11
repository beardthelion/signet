/**
 * S3 adapter tests (src/server/store/s3.ts).
 *
 * No bucket and no socket: the constructor checks run on settings alone, and
 * get() runs against a fake client. The point of get() is the split between
 * "the object is not there" (null) and "the store is broken" (throw), so each
 * way Bun can report a missing object gets its own case, plus the exists()
 * fallback in both directions.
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
