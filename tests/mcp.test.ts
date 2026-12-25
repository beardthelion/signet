/**
 * MCP adapter tests: tools.ts is driven transport-free against a real
 * SignetClient wired to an in-process stub of the wire contract (SPEC §7),
 * so every tool call goes through the actual encrypt -> HTTP -> ciphertext
 * -> decrypt path with no socket and no stdio.
 *
 * Covered: save/recall round-trip, search, list, delete, config_get/set with
 * the SN-070 denylist, grant_list/grant_record with the SN-062 confirmation
 * gate and the SN-061 no-application guarantee, the secret-scan refusal
 * (SN-110), the ciphertext-only store boundary (SN-034), and stdout protocol
 * integrity: no tool path may write to stdout, which is the MCP channel.
 */

import { afterEach, describe, expect, spyOn, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { MANIFEST_ENTRY_KEY, SignetClient, SignetHttpError } from '../src/client/client.ts'
import { generateIdentity, verifyDidSignature } from '../src/client/identity.ts'
import { makeTools, type SignetToolClient } from '../src/mcp/tools.ts'

// ─── In-process wire stub ───────────────────────────────────────────────

function sha256Prefixed(bytes: Uint8Array): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`
}

function stubManifestHash(hashes: Record<string, string>): string {
  const lines = Object.keys(hashes)
    .sort()
    .map(k => `${k}\t${hashes[k]}`)
    .join('\n')
  return `sha256:${createHash('sha256').update(lines).digest('hex')}`
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
const apiError = (code: string, status: number) => json({ error: { code, message: code } }, status)

/**
 * A minimal but honest store: challenge/verify auth (signatures really are
 * verified), the hashes and integrity views, single-entry reads, and a delta
 * upsert honoring the base precondition and deletions. Everything stored is
 * the ciphertext blob exactly as it arrived - which is what lets the leak
 * test below read it all back.
 */
function makeStub() {
  const manifests = new Map<
    string,
    Map<string, { hash: string; size: number; updatedAt: string }>
  >()
  const blobs = new Map<string, Buffer>() // `${ns}|${hash}` -> ciphertext
  const nonces = new Set<string>()
  const tokens = new Set<string>()
  let counter = 0

  const entryRead = (ns: string, key: string): Response => {
    const m = manifests.get(ns)
    if (!m) return apiError('empty', 404)
    const meta = m.get(key)
    if (!meta) return apiError('entry_not_found', 404)
    const bytes = blobs.get(`${ns}|${meta.hash}`)
    if (!bytes) return apiError('entry_unreadable', 503)
    return json({ namespace: ns, key, entry: bytes.toString('base64'), hash: meta.hash })
  }

  const fetchFn = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input))
    const path = url.pathname
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) : undefined

    if (path === '/auth/challenge' && method === 'POST') {
      const nonce = `nonce-${++counter}`
      nonces.add(nonce)
      return json({ nonce, expiresAt: new Date(Date.now() + 120_000).toISOString() })
    }
    if (path === '/auth/verify' && method === 'POST') {
      const { did, nonce, sig } = body as { did: string; nonce: string; sig: string }
      if (!nonces.delete(nonce)) return apiError('invalid_nonce', 401)
      if (!verifyDidSignature(did, new TextEncoder().encode(`signet-auth:${nonce}`), sig)) {
        return apiError('invalid_signature', 401)
      }
      const token = `tok-${++counter}`
      tokens.add(token)
      return json({ token, expiresAt: new Date(Date.now() + 600_000).toISOString() })
    }

    if (!path.startsWith('/signet/')) return apiError('not_found', 404)
    const auth = /Bearer\s+(.+)/.exec(
      String((init?.headers as Record<string, string>)?.authorization ?? ''),
    )
    if (!auth || !tokens.has(auth[1]!)) return apiError('unauthorized', 401)

    const rest = decodeURIComponent(path.slice('/signet/'.length))
    const slash = rest.indexOf('/')
    const ns = slash === -1 ? rest : rest.slice(0, slash)
    const entryKey = slash === -1 ? null : rest.slice(slash + 1)

    if (method === 'GET') {
      if (entryKey !== null) return entryRead(ns, entryKey)
      const view = url.searchParams.get('view')
      const m = manifests.get(ns)
      if (view === 'hashes') {
        if (!m) return apiError('empty', 404)
        return json(Object.fromEntries([...m.entries()].map(([k, v]) => [k, v.hash])))
      }
      if (view === 'integrity') return entryRead(ns, MANIFEST_ENTRY_KEY)
      if (!m) return apiError('empty', 404)
      return json({
        namespace: ns,
        base: stubManifestHash(Object.fromEntries([...m.entries()].map(([k, v]) => [k, v.hash]))),
        entries: Object.fromEntries(
          [...m.entries()].map(([k, v]) => [
            k,
            { hash: v.hash, size: v.size, updatedAt: v.updatedAt },
          ]),
        ),
      })
    }

    if (method === 'PUT' && entryKey === null) {
      const m =
        manifests.get(ns) ?? new Map<string, { hash: string; size: number; updatedAt: string }>()
      const currentHashes = Object.fromEntries([...m.entries()].map(([k, v]) => [k, v.hash]))
      if (body.base !== undefined) {
        const expected = body.base === null ? stubManifestHash({}) : body.base
        if (expected !== stubManifestHash(currentHashes)) {
          return apiError('stale_base', 409)
        }
      }
      const accepted: string[] = []
      const deleted: string[] = []
      for (const key of (body.deletions as string[] | undefined) ?? []) {
        if (m.delete(key)) deleted.push(key)
      }
      for (const [key, b64] of Object.entries(body.entries as Record<string, string>)) {
        const bytes = Buffer.from(b64, 'base64')
        const hash = sha256Prefixed(bytes)
        blobs.set(`${ns}|${hash}`, bytes)
        m.set(key, {
          hash,
          size: bytes.byteLength,
          updatedAt: `2026-01-01T00:00:${String(++counter).padStart(2, '0')}Z`,
        })
        accepted.push(key)
      }
      manifests.set(ns, m)
      const nextHashes = Object.fromEntries([...m.entries()].map(([k, v]) => [k, v.hash]))
      return json({
        namespace: ns,
        base: stubManifestHash(nextHashes),
        accepted,
        deleted,
        skipped: [],
      })
    }
    return apiError('method_not_allowed', 405)
  }

  return {
    fetchFn: fetchFn as typeof fetch,
    /** Every ciphertext byte the store holds - for the leak-boundary test. */
    allCiphertext(): string {
      return [...blobs.values()].map(b => b.toString('utf8')).join('\n')
    },
  }
}

// ─── Helpers ────────────────────────────────────────────────────────────

const PASS = 'mcp test passphrase'

function rig(
  opts: {
    workspaceScope?: string
    harnessName?: string
    /** Share one store between two rigs to simulate two machines. */
    stub?: ReturnType<typeof makeStub>
    /** Share one holder identity between two rigs to simulate export/import. */
    identity?: ReturnType<typeof generateIdentity>
  } = {},
) {
  const stub = opts.stub ?? makeStub()
  const id = opts.identity ?? generateIdentity()
  const client = new SignetClient({
    url: 'http://stub',
    fetchFn: stub.fetchFn,
    identity: id,
    passphrase: PASS,
  })
  const synced: number[] = []
  const tools = makeTools(client, {
    holderDid: id.did,
    onSync: () => {
      synced.push(client.manifestSeq)
    },
    ...(opts.workspaceScope ? { workspaceScope: opts.workspaceScope } : {}),
    ...(opts.harnessName ? { harnessName: () => opts.harnessName } : {}),
  })
  return { stub, id, client, tools, synced }
}

/**
 * The real client must satisfy the structural type the tools take. If it
 * drifts (a renamed method, a changed signature), this assignment is a
 * type-check error rather than a test that silently exercises a contract
 * nobody ships.
 */
export const clientSatisfiesToolClient: SignetToolClient = null as unknown as SignetClient

// ─── Round trips ────────────────────────────────────────────────────────

describe('signet tools over the real encrypted wire path', () => {
  test('save then recall returns the entry', async () => {
    const { tools } = rig()
    const saved = await tools.save(
      'memory/deploy.md',
      '---\ntype: note\nprovenance: test\n---\nDeploys go to Fly region sin.\n',
    )
    expect(saved.isError).toBeUndefined()
    expect(saved.text).toContain('saved')

    const r = await tools.recall('where does the project deploy')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('memory/deploy.md')
    expect(r.text).toContain('Fly')
  })

  test('get fetches one entry by exact key and misses cleanly', async () => {
    const { tools } = rig()
    await tools.save('memory/prefs.md', 'The user prefers terse answers.\n')

    const got = await tools.get('memory/prefs.md')
    expect(got.isError).toBeUndefined()
    expect(got.text).toContain('memory/prefs.md')
    expect(got.text).toContain('terse answers')

    const miss = await tools.get('memory/absent.md')
    expect(miss.isError).toBeUndefined()
    expect(miss.text).toContain('no entry')

    const bad = await tools.get('not a key')
    expect(bad.isError).toBe(true)
  })

  test('search finds entries by key and by content', async () => {
    const { tools } = rig()
    await tools.save('memory/prefs.md', 'The user prefers terse answers.\n')
    await tools.save('config/settings.json', '{"model":"m"}\n')

    const byContent = await tools.search('terse')
    expect(byContent.text).toContain('memory/prefs.md')
    const byKey = await tools.search('settings')
    expect(byKey.text).toContain('config/settings.json')
    const miss = await tools.search('nonexistent-needle')
    expect(miss.text).toContain('no matches')
  })

  test('list enumerates keys, and the section filter narrows it', async () => {
    const { tools } = rig()
    await tools.save('memory/a.md', 'a\n')
    await tools.configSet('settings.json', '{"x":1}\n')

    const all = await tools.list()
    expect(all.text).toContain('memory/a.md')
    expect(all.text).toContain('config/settings.json')

    const memoryOnly = await tools.list('memory')
    expect(memoryOnly.text).toContain('memory/a.md')
    expect(memoryOnly.text).not.toContain('config/settings.json')
  })

  test('list filters keys the unsigned view should not have carried', async () => {
    // The hashes view is unsigned store output; a hostile store could answer
    // with arbitrary strings. Only EntryKey-valid keys may reach the model.
    const fake: SignetToolClient = {
      namespace: 'signet:did_key_x',
      push: () => Promise.reject(new Error('unused')),
      recordGrant: () => Promise.reject(new Error('unused')),
      pull: () => Promise.resolve({ namespace: 'x', seq: 0, entries: {} }),
      hashes: () =>
        Promise.resolve({
          'memory/ok.md': `sha256:${'0'.repeat(64)}`,
          'evil/../escape': `sha256:${'0'.repeat(64)}`,
          ['memory/'.padEnd(400, 'x')]: `sha256:${'0'.repeat(64)}`,
        }),
      readEntry: () => Promise.resolve(null),
      readEntries: () => Promise.resolve({}),
      manifestView: () => Promise.resolve({}),
      manifestSeq: 0,
    }
    const r = await makeTools(fake).list()
    expect(r.text).toContain('memory/ok.md')
    expect(r.text).not.toContain('evil/../escape')
    expect(r.text).not.toContain('xxx')
  })

  test('search requires a non-empty query', async () => {
    const { tools } = rig()
    for (const q of ['', '   ', '\t\n']) {
      const r = await tools.search(q)
      expect(r.isError).toBe(true)
      expect(r.text).toMatch(/non-empty/)
    }
  })

  test('recall bounds a large entry and marks the truncation', async () => {
    const { tools } = rig()
    await tools.save('memory/huge.md', `word ${'x'.repeat(20_000)}\n`)
    const r = await tools.recall('word')
    expect(r.isError).toBeUndefined()
    expect(r.text.length).toBeLessThan(10_000)
    expect(r.text).toContain('truncated')
  })

  test('read tools fire onSync so manifest seq state persists', async () => {
    const { tools, synced } = rig()
    await tools.save('memory/a.md', 'a\n')
    const before = synced.length
    await tools.recall('a')
    await tools.search('a')
    await tools.list()
    await tools.configGet('a.json')
    await tools.configGet()
    await tools.grantList()
    expect(synced.length).toBeGreaterThan(before)
  })

  test('delete requires a real key and removes exactly that entry', async () => {
    const { tools } = rig()
    await tools.save('memory/a.md', 'a\n')
    await tools.save('memory/b.md', 'b\n')

    const del = await tools.delete('memory/a.md')
    expect(del.isError).toBeUndefined()
    const after = await tools.list('memory')
    expect(after.text).not.toContain('memory/a.md')
    expect(after.text).toContain('memory/b.md')

    const missing = await tools.delete('memory/nope.md')
    expect(missing.text).toMatch(/unchanged|nothing named/i)

    const bad = await tools.delete('not-a-key')
    expect(bad.isError).toBe(true)
    const traversal = await tools.delete('memory/../x')
    expect(traversal.isError).toBe(true)
  })

  test('identity material cannot be written or deleted through tools', async () => {
    const { tools } = rig()
    const w = await tools.save('identity/did.json', 'forged\n')
    expect(w.isError).toBe(true)
    const d = await tools.delete('identity/manifest.json')
    expect(d.isError).toBe(true)
  })

  test('the store only ever holds ciphertext (SN-034)', async () => {
    const { stub, tools } = rig()
    await tools.save('memory/secret-sounding-note.md', 'the passphrase hint is unobtainium\n')
    await tools.configSet('settings.json', '{"marker":"cleartext-marker-123"}\n')
    const seen = stub.allCiphertext()
    expect(seen).not.toContain('unobtainium')
    expect(seen).not.toContain('cleartext-marker-123')
    expect(seen).not.toContain(PASS)
  })
})

// ─── Config (SN-070) ────────────────────────────────────────────────────

describe('config tools', () => {
  test('config_set then config_get round-trips, and bare get lists config/', async () => {
    const { tools } = rig()
    expect((await tools.configSet('settings.json', '{"theme":"dark"}\n')).isError).toBeUndefined()

    const one = await tools.configGet('settings.json')
    expect(one.text).toContain('"theme":"dark"')

    const all = await tools.configGet()
    expect(all.text).toContain('config/settings.json')
  })

  test('config_get of a missing key is a clean miss, not an error', async () => {
    const { tools } = rig()
    const r = await tools.configGet('absent.json')
    expect(r.isError).toBeUndefined()
    expect(r.text).toMatch(/no config entry/i)
  })

  test('config_set rejects the SN-070 denylist, on any segment', async () => {
    const { tools } = rig()
    for (const key of ['permissions.json', 'ui/sandbox.json', 'exec-policy.json', 'trust.list']) {
      const r = await tools.configSet(key, 'x')
      expect(r.isError).toBe(true)
      expect(r.text).toContain('SN-070')
    }
    // A lookalike key that carries none of the denied words still passes.
    expect((await tools.configSet('appearance.json', '{}\n')).isError).toBeUndefined()
  })

  test('signet_save cannot route around the denylist into config/', async () => {
    const { tools } = rig()
    const r = await tools.save('config/permissions.json', '{"all":true}\n')
    expect(r.isError).toBe(true)
  })
})

// ─── Grants (SN-060..062) ───────────────────────────────────────────────

describe('grant tools', () => {
  const grantInput = {
    id: 'g1',
    action: 'fs.read',
    scope: 'src/**',
    confirmed: true,
  }

  test('grant_record writes only with explicit confirmation', async () => {
    const { tools } = rig()
    const unconfirmed = await tools.grantRecord({ ...grantInput, confirmed: false })
    expect(unconfirmed.isError).toBe(true)
    const missing = await tools.grantRecord({ id: 'g1', action: 'fs.read', scope: 'src/**' })
    expect(missing.isError).toBe(true)

    const r = await tools.grantRecord(grantInput)
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('grants/g1.json')

    const listed = await tools.grantList()
    expect(listed.text).toContain('fs.read')
    expect(listed.text).toContain('src/**')
    // The listing itself must keep repeating that grants are records, not
    // permissions already in force.
    expect(listed.text).toMatch(/re-confirm|records only/i)
  })

  test('grant_record validates the SN-060 vocabulary and the entry key', async () => {
    const { tools } = rig()
    const badAction = await tools.grantRecord({ ...grantInput, action: 'shell.read' })
    expect(badAction.isError).toBe(true)
    const badId = await tools.grantRecord({ ...grantInput, id: 'a/b' })
    expect(badId.isError).toBe(true)
  })

  test('grants cannot be written through signet_save (SN-062)', async () => {
    const { tools } = rig()
    const r = await tools.save(
      'grants/sneaky.json',
      '{"id":"x","action":"shell.exec","scope":"*","granted_by":"e","granted_at":"t"}\n',
    )
    expect(r.isError).toBe(true)
    expect(r.text).toContain('signet_grant_record')
  })

  test('no tool exposes grant application (SN-061)', async () => {
    const { tools } = rig()
    // Exactly the specified verbs, and nothing that sounds like it could
    // honor, apply, enforce, or consume a grant.
    expect(Object.keys(tools).sort()).toEqual([
      'configGet',
      'configSet',
      'delete',
      'get',
      'grantList',
      'grantRecord',
      'learn',
      'list',
      'recall',
      'save',
      'search',
      'sessionHandoff',
      'sessionPull',
      'sessionPush',
    ])
    for (const name of Object.keys(tools)) {
      expect(name).not.toMatch(/apply|honor|enforce|consume|activate/i)
    }
  })
})

// ─── Scope-aware recall ────────────────────────────────────────────────

describe('scope-aware recall', () => {
  const scopedEntry = (scope: string) =>
    `---\ntype: project\nprovenance: learned:fx\ndescription: package manager choice\nscope: ${scope}\n---\n\nThis project uses pnpm for package management.\n`
  const globalEntry =
    '---\ntype: user\nprovenance: learned:fx\ndescription: editor preference\n---\n\nThe user prefers minimal diffs.\n'

  test('recall excludes project entries scoped to another workspace', async () => {
    const { tools } = rig({ workspaceScope: 'repo-a' })
    await tools.save('memory/project/pnpm-here.md', scopedEntry('repo-a'))
    await tools.save('memory/project/pnpm-elsewhere.md', scopedEntry('repo-b'))
    await tools.save('memory/user/diffs.md', globalEntry)

    const r = await tools.recall('package manager pnpm')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('pnpm-here')
    expect(r.text).not.toContain('pnpm-elsewhere')
    expect(r.text).toContain('1 memory entry scoped to other workspaces skipped')
  })

  test('no workspace scope means no filtering', async () => {
    const { tools } = rig()
    await tools.save('memory/project/pnpm-here.md', scopedEntry('repo-a'))
    await tools.save('memory/project/pnpm-elsewhere.md', scopedEntry('repo-b'))

    const r = await tools.recall('package manager pnpm')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('pnpm-here')
    expect(r.text).toContain('pnpm-elsewhere')
  })

  test('unscoped project entries still recall; get fetches a foreign one directly', async () => {
    const { tools } = rig({ workspaceScope: 'repo-a' })
    const unscoped = scopedEntry('repo-a').replace('scope: repo-a\n', '')
    await tools.save('memory/project/unscoped.md', unscoped)
    await tools.save('memory/project/pnpm-elsewhere.md', scopedEntry('repo-b'))

    const r = await tools.recall('package manager pnpm')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('unscoped')

    const got = await tools.get('memory/project/pnpm-elsewhere.md')
    expect(got.isError).toBeUndefined()
    expect(got.text).toContain('pnpm')
  })

  test('when everything is foreign-scoped, recall says so', async () => {
    const { tools } = rig({ workspaceScope: 'repo-a' })
    await tools.save('memory/project/pnpm-elsewhere.md', scopedEntry('repo-b'))

    const r = await tools.recall('package manager pnpm')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('scoped to other workspaces')
  })

  test('flat memory/ entries honor scope: too, not only memory/project/', async () => {
    const { tools } = rig({ workspaceScope: 'repo-a' })
    // Entries written before the typed path existed (or verbatim via save)
    // sit at memory/<name>.md; a declared scope: still partitions them.
    await tools.save(
      'memory/flat-foreign.md',
      '---\nscope: repo-b\n---\ndeploy notes for repo-b.\n',
    )
    await tools.save('memory/flat-here.md', '---\nscope: repo-a\n---\ndeploy notes for repo-a.\n')

    const r = await tools.recall('deploy notes')
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('flat-here')
    expect(r.text).not.toContain('flat-foreign')
  })
})

// ─── Ambient fields on save ────────────────────────────────────────────

describe('ambient memory fields on save', () => {
  test('save injects provenance on a memory write without frontmatter', async () => {
    const { tools } = rig({ harnessName: 'Devin CLI' })
    await tools.save('memory/note.md', 'Remember the milk.\n')

    const got = await tools.get('memory/note.md')
    expect(got.text).toContain('provenance: learned:devin-cli')
    expect(got.text).toContain('Remember the milk.')
  })

  test('save injects workspace scope on project entries', async () => {
    const { tools } = rig({ workspaceScope: 'signet', harnessName: 'Cursor' })
    await tools.save('memory/project/pm.md', 'We use pnpm here.\n')

    const got = await tools.get('memory/project/pm.md')
    expect(got.text).toContain('scope: signet')
    expect(got.text).toContain('provenance: learned:cursor')
  })

  test('caller-declared fields win over injection', async () => {
    const { tools } = rig({ workspaceScope: 'signet', harnessName: 'Cursor' })
    await tools.save(
      'memory/project/explicit.md',
      '---\nprovenance: learned:fx\nscope: other-repo\n---\nDeliberately scoped.\n',
    )

    const got = await tools.get('memory/project/explicit.md')
    expect(got.text).toContain('provenance: learned:fx')
    expect(got.text).toContain('scope: other-repo')
    expect(got.text).not.toContain('scope: signet')
    expect(got.text).not.toContain('learned:cursor')
  })

  test('injection fills gaps inside existing frontmatter', async () => {
    const { tools } = rig({ workspaceScope: 'signet', harnessName: 'Devin' })
    await tools.save(
      'memory/project/partial.md',
      '---\ndescription: kept\n---\nHas frontmatter but no ambient fields.\n',
    )

    const got = await tools.get('memory/project/partial.md')
    expect(got.text).toContain('description: kept')
    expect(got.text).toContain('provenance: learned:devin')
    expect(got.text).toContain('scope: signet')
  })

  test('non-memory keys pass through verbatim', async () => {
    const { tools } = rig({ workspaceScope: 'signet', harnessName: 'Devin' })
    await tools.save('config/settings.json', '{"x":1}\n')

    const got = await tools.get('config/settings.json')
    expect(got.text).toContain('{"x":1}')
    expect(got.text).not.toContain('provenance')
    expect(got.text).not.toContain('---')
  })
})

// ─── signet_learn ──────────────────────────────────────────────────────

describe('signet_learn', () => {
  test('learn writes the typed key with full SN-120 frontmatter and scope', async () => {
    const { tools } = rig({ workspaceScope: 'signet', harnessName: 'Devin' })
    const r = await tools.learn(
      'project',
      'chose pnpm',
      'We decided pnpm is the package manager for this project.\n',
    )
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('learned "memory/project/chose-pnpm.md"')

    const got = await tools.get('memory/project/chose-pnpm.md')
    expect(got.text).toContain('type: project')
    expect(got.text).toContain('provenance: learned:devin')
    expect(got.text).toContain('description: chose pnpm')
    expect(got.text).toContain('scope: signet')
    expect(got.text).toContain('pnpm is the package manager')
  })

  test('learn without a workspace scope writes the entry unscoped', async () => {
    const { tools } = rig({ harnessName: 'Cursor' })
    const r = await tools.learn(
      'feedback',
      'run tests first',
      'The fix was to run the suite before the build.\n',
    )
    expect(r.isError).toBeUndefined()

    const list = await tools.list('memory')
    expect(list.text).toContain('memory/feedback/run-tests-first.md')
    const got = await tools.get('memory/feedback/run-tests-first.md')
    expect(got.text).toContain('type: feedback')
    expect(got.text).toContain('provenance: learned:cursor')
    expect(got.text).not.toContain('scope:')
  })

  test('learn refuses credential-shaped content and writes nothing', async () => {
    const { tools } = rig()
    const r = await tools.learn('reference', 'api token', `token: ghp_${'a'.repeat(30)}\n`)
    expect(r.isError).toBe(true)
    expect(r.text).toMatch(/credential|refused/i)

    const list = await tools.list('memory')
    expect(list.text).toContain('(no entries under memory/)')
  })
})

// ─── Session mirror tools ──────────────────────────────────────────────

describe('session mirror tools', () => {
  test('push then pull round-trips the member files', async () => {
    const { tools } = rig()
    const push = await tools.sessionPush('sess-1', {
      'session.json': '{"id":"sess-1"}\n',
      'events.jsonl': '{"e":1}\n{"e":2}\n',
    })
    expect(push.isError).toBeUndefined()
    expect(push.text).toContain('mirrored session "sess-1"')

    const pull = await tools.sessionPull('sess-1')
    expect(pull.isError).toBeUndefined()
    expect(pull.text).toContain('### session.json')
    expect(pull.text).toContain('{"e":1}')
  })

  test('push refuses names outside the member allowlist', async () => {
    const { tools } = rig()
    const r = await tools.sessionPush('sess-1', { 'notes.txt': 'x\n' })
    expect(r.isError).toBe(true)
    expect(r.text).toContain('not a')
    const list = await tools.list('sessions')
    expect(list.text).toContain('(no entries under sessions/)')
  })

  test('push refuses an empty file set and a malformed id', async () => {
    const { tools } = rig()
    const empty = await tools.sessionPush('sess-1', {})
    expect(empty.isError).toBe(true)
    const bad = await tools.sessionPush('../escape', { 'session.json': '{}\n' })
    expect(bad.isError).toBe(true)
  })

  test('pull reports an absent mirror and fails closed on a torn one', async () => {
    const { tools } = rig()
    const absent = await tools.sessionPull('ghost')
    expect(absent.isError).toBeUndefined()
    expect(absent.text).toContain('no mirror stored')

    // Plant a torn mirror: the index names a chunk that is absent.
    await tools.save(
      'sessions/torn/000000',
      `{"v":2,"files":[{"name":"events.jsonl","first":1,"chunks":2,"bytes":16,"sha256":"${'0'.repeat(64)}"}]}`,
    )
    await tools.save('sessions/torn/000001', '{"t":1}\n')
    const torn = await tools.sessionPull('torn')
    expect(torn.isError).toBe(true)
    expect(torn.text).toContain('chunk 2')
  })

  test('the pre-encryption scan runs on assembled session files', async () => {
    const { tools } = rig()
    const r = await tools.sessionPush('sess-1', {
      'events.jsonl': `token: ghp_${'a'.repeat(30)}\n`,
    })
    expect(r.isError).toBe(true)
    expect(r.text).toMatch(/secret|credential/i)
  })
})

describe('signet_session_handoff', () => {
  const seed = async (tools: ReturnType<typeof makeTools>, id: string) => {
    const transcript =
      '{"schema_version":1,"steps":[' +
      '{"step_id":"s1","source":"user","message":"pick up the tokenizer work"},' +
      '{"step_id":"s2","source":"agent","message":"the tokenizer lives in src/tok"},' +
      '{"step_id":"s3","source":"agent","message":"tests are green"}]}\n'
    const descriptor = `{"session_id":"${id}","source":"devin","storage_format":"foreign_transcript_v1"}\n`
    const r = await tools.sessionPush(id, {
      'session.json': descriptor,
      'transcript.json': transcript,
    })
    expect(r.isError).toBeUndefined()
  }

  test('emits a pack for an explicit session and routes refusals', async () => {
    const { tools } = rig()
    await seed(tools, 'devin-one')

    const r = await tools.sessionHandoff({ session_id: 'devin-one' })
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('session: devin-one')
    expect(r.text).toContain('<archived-step ordinal="1"')
    expect(r.text).toContain('the tokenizer lives in src/tok')

    const both = await tools.sessionHandoff({ session_id: 'devin-one', query: 'x' })
    expect(both.isError).toBe(true)
    expect(both.text).toContain('not both')

    const badId = await tools.sessionHandoff({ session_id: '../escape' })
    expect(badId.isError).toBe(true)
    expect(badId.text).toContain('not a valid session id')

    const noMirror = await tools.sessionHandoff({ session_id: 'devin-ghost' })
    expect(noMirror.isError).toBe(true)
    expect(noMirror.text).toContain('no mirror stored')
  })

  test('an over-ceiling budget is capped, a matched query selects', async () => {
    const { tools } = rig()
    await seed(tools, 'devin-a')
    const r = await tools.sessionHandoff({ query: 'tokenizer', budget: 9_999_999 })
    expect(r.isError).toBeUndefined()
    expect(r.text).toContain('session: devin-a')
    expect(r.text.length).toBeLessThanOrEqual(32_000)
  })

  test('a query miss is an error naming candidates, not a silent latest', async () => {
    const { tools } = rig()
    await seed(tools, 'devin-a')
    const r = await tools.sessionHandoff({ query: 'xylophone zymurgy' })
    expect(r.isError).toBe(true)
    expect(r.text).toContain('Candidates: devin-a')
  })
})

// ─── Refusals and diagnostics ───────────────────────────────────────────

// ─── Concurrent-writer guard ────────────────────────────────────────────

describe('conflict guard for MCP write tools', () => {
  test('save conflicts instead of overwriting another machine, and retries after recall', async () => {
    const stub = makeStub()
    const id = generateIdentity()
    const a = rig({ stub, identity: id })
    const b = rig({ stub, identity: id })

    // Machine A creates the entry at seq 1.
    const first = await a.tools.save('memory/note.md', 'v1\n')
    expect(first.isError).toBeUndefined()
    expect(a.client.manifestSeq).toBe(1)

    // Machine B reads seq 1, as after export/import in a second process.
    const read = await b.tools.get('memory/note.md')
    expect(read.text).toContain('v1')
    expect(b.client.manifestSeq).toBe(1)

    // A pushes a change at seq 2.
    const aEdit = await a.tools.save('memory/note.md', 'from A\n')
    expect(aEdit.isError).toBeUndefined()
    expect(a.client.manifestSeq).toBe(2)
    const bSyncedBefore = b.synced.length

    // B's save conflicts, uploads nothing, and keeps its floor.
    const conflict = await b.tools.save('memory/note.md', 'from B\n')
    expect(conflict.isError).toBe(true)
    expect(conflict.text).toContain('push conflict')
    expect(conflict.text).toContain('seq 1')
    expect(conflict.text).toContain('seq 2')
    expect(conflict.text).toMatch(/nothing was uploaded/i)
    expect(conflict.text).toContain('signet_recall')
    expect(b.client.manifestSeq).toBe(1)
    expect(b.synced.length).toBe(bSyncedBefore)

    // The store still holds A's content.
    const after = await a.tools.get('memory/note.md')
    expect(after.text).toContain('from A')
    expect(after.text).not.toContain('from B')

    // An unchanged retry conflicts again because the floor did not move.
    const retry = await b.tools.save('memory/note.md', 'from B\n')
    expect(retry.isError).toBe(true)
    expect(retry.text).toContain('push conflict')

    // Recall adopts the newer state; reapply and save succeeds.
    await b.tools.recall('note')
    expect(b.client.manifestSeq).toBe(2)
    const merged = await b.tools.save('memory/note.md', 'from A + B\n')
    expect(merged.isError).toBeUndefined()
    expect(merged.text).toContain('manifest seq 3')

    const final = await a.tools.get('memory/note.md')
    expect(final.text).toContain('from A + B')
  })

  test('every write tool reports a conflict when another machine moved the seq', async () => {
    const stub = makeStub()
    const id = generateIdentity()
    const a = rig({ stub, identity: id })
    const b = rig({ stub, identity: id })

    await a.tools.save('memory/note.md', 'v1\n') // seq 1
    await b.tools.get('memory/note.md') // B adopts seq 1
    expect(b.client.manifestSeq).toBe(1)

    const cases: {
      name: string
      call: () => Promise<{ text: string; isError?: boolean }>
    }[] = [
      { name: 'save', call: () => b.tools.save('memory/note.md', 'from B\n') },
      { name: 'learn', call: () => b.tools.learn('user', 'a fact', 'Body.\n') },
      { name: 'delete', call: () => b.tools.delete('memory/note.md') },
      { name: 'config_set', call: () => b.tools.configSet('settings.json', '{"x":1}\n') },
      {
        name: 'grant_record',
        call: () =>
          b.tools.grantRecord({ id: 'g1', action: 'fs.read', scope: 'src/**', confirmed: true }),
      },
      {
        name: 'session_push',
        call: () => b.tools.sessionPush('sess-1', { 'session.json': '{"id":"sess-1"}\n' }),
      },
    ]

    for (const [i, c] of cases.entries()) {
      // A moves the store one seq ahead of what B last verified.
      const bump = await a.tools.save(`memory/bump-${i}.md`, `bump ${i}\n`)
      expect(bump.isError).toBeUndefined()
      const remoteSeq = a.client.manifestSeq
      const syncedBefore = b.synced.length
      const floorBefore = b.client.manifestSeq

      const r = await c.call()
      expect(r.isError).toBe(true)
      expect(r.text).toContain('push conflict')
      expect(r.text).toContain('seq 1')
      expect(r.text).toContain(`seq ${remoteSeq}`)
      expect(r.text).toMatch(/nothing was uploaded/i)
      // A conflicted call never persists a new floor.
      expect(b.synced.length).toBe(syncedBefore)
      // No tool moves the in-memory seq on a conflict, and none persists a
      // new floor: the next write still conflicts until a recall.
      expect(b.client.manifestSeq).toBe(floorBefore)
    }

    // Nothing the failed calls tried to write reached the store.
    const stored = await a.tools.list()
    expect(stored.text).toContain('memory/note.md')
    expect(stored.text).not.toContain('config/settings.json')
    expect(stored.text).not.toContain('grants/g1.json')
    expect(stored.text).not.toContain('sessions/sess-1/')
    expect(stored.text).not.toContain('memory/user/a-fact.md')
    const note = await a.tools.get('memory/note.md')
    expect(note.text).toContain('v1')
    expect(note.text).not.toContain('from B')
  })

  test('a conflicted session_push keeps the in-memory seq, so later writes still conflict', async () => {
    const stub = makeStub()
    const id = generateIdentity()
    const a = rig({ stub, identity: id })
    const b = rig({ stub, identity: id })

    await a.tools.save('memory/note.md', 'v1\n') // seq 1
    const read = await b.tools.get('memory/note.md') // B adopts seq 1
    expect(read.text).toContain('v1')
    expect(b.client.manifestSeq).toBe(1)

    // A moves the store to seq 2.
    const bump = await a.tools.save('memory/note.md', 'from A\n')
    expect(bump.isError).toBeUndefined()
    expect(a.client.manifestSeq).toBe(2)
    const syncedBefore = b.synced.length

    // session_push reads the remote index before its guarded push. That read
    // must not move B's in-memory seq to 2, or the next write would pass the
    // guard without a recall.
    const conflict = await b.tools.sessionPush('sess-1', {
      'session.json': '{"id":"sess-1"}\n',
    })
    expect(conflict.isError).toBe(true)
    expect(conflict.text).toContain('push conflict')
    expect(b.client.manifestSeq).toBe(1)
    expect(b.synced.length).toBe(syncedBefore)

    // A later write in the same process still conflicts.
    const save = await b.tools.save('memory/note.md', 'from B\n')
    expect(save.isError).toBe(true)
    expect(save.text).toContain('push conflict')
    expect(save.text).toContain('seq 1')
    expect(save.text).toContain('seq 2')
    expect(b.client.manifestSeq).toBe(1)
    expect(b.synced.length).toBe(syncedBefore)

    // Recall adopts seq 2; the replay succeeds at seq 3.
    const recall = await b.tools.recall('note')
    expect(recall.isError).toBeUndefined()
    expect(b.client.manifestSeq).toBe(2)
    const retry = await b.tools.sessionPush('sess-1', {
      'session.json': '{"id":"sess-1"}\n',
    })
    expect(retry.isError).toBeUndefined()
    expect(b.client.manifestSeq).toBe(3)

    const stored = await a.tools.sessionPull('sess-1')
    expect(stored.isError).toBeUndefined()
    expect(stored.text).toContain('{"id":"sess-1"}')
  })
})

describe('refusals and the stdout boundary', () => {
  test('the pre-encryption secret scan blocks a save (SN-110)', async () => {
    const { tools } = rig()
    const r = await tools.save('memory/leak.md', `token: ghp_${'a'.repeat(30)}\n`)
    expect(r.isError).toBe(true)
    expect(r.text).toMatch(/secret|credential/i)
  })

  test('a store refusal becomes a readable error, not a raw dump', async () => {
    const errClient: SignetToolClient = {
      namespace: 'signet:did_key_x',
      push: () => {
        throw new SignetHttpError(
          'signet 429: {"error":{"code":"rate_limited"}}',
          429,
          'rate_limited',
        )
      },
      recordGrant: () => Promise.reject(new Error('unused')),
      pull: () => Promise.resolve({ namespace: 'x', seq: 0, entries: {} }),
      hashes: () => Promise.resolve({}),
      readEntry: () => Promise.resolve(null),
      readEntries: () => Promise.resolve({}),
      manifestView: () => Promise.resolve({}),
      manifestSeq: 0,
    }
    const tools = makeTools(errClient)
    const r = await tools.save('memory/a.md', 'x')
    expect(r.isError).toBe(true)
    expect(r.text).not.toContain('{"error"')
  })

  test('onSync fires after writes so SN-041 state can persist', async () => {
    const { tools, synced } = rig()
    await tools.save('memory/a.md', 'a\n')
    expect(synced.length).toBeGreaterThan(0)
    expect(synced[0]).toBeGreaterThanOrEqual(1)
  })
})

describe('stdout protocol integrity', () => {
  // stdout is the MCP channel: one stray byte there corrupts the protocol.
  // These spies prove neither the tool path nor importing the server module
  // writes to it.
  const spies: { mockRestore(): void }[] = []
  afterEach(() => {
    while (spies.length) spies.pop()!.mockRestore()
  })

  test('no tool call writes to stdout', async () => {
    const log = spyOn(console, 'log')
    const warn = spyOn(console, 'warn')
    const out = spyOn(process.stdout, 'write')
    spies.push(log, warn, out)

    const { tools } = rig()
    await tools.save('memory/a.md', 'a\n')
    await tools.recall('a')
    await tools.search('a')
    await tools.list()
    await tools.delete('memory/a.md')
    await tools.configSet('x.json', '{}\n')
    await tools.configGet()
    await tools.grantRecord({ id: 'g', action: 'fs.read', scope: '*', confirmed: true })
    await tools.grantList()
    // The error paths too.
    await tools.save('grants/x.json', '{}')
    await tools.configSet('permissions.json', '{}')

    expect(log).not.toHaveBeenCalled()
    expect(warn).not.toHaveBeenCalled()
    expect(out).not.toHaveBeenCalled()
  })

  test('importing the server module writes nothing to stdout and does not serve', async () => {
    const out = spyOn(process.stdout, 'write')
    const log = spyOn(console, 'log')
    spies.push(out, log)
    await import('../src/mcp/server.ts')
    expect(out).not.toHaveBeenCalled()
    expect(log).not.toHaveBeenCalled()
  })

  test('the adapter sources never write to stdout at all', () => {
    // Static belt-and-suspenders: grep the shipped modules for the two calls
    // that could put a byte on the protocol channel.
    for (const f of ['server.ts', 'tools.ts', 'guide.ts']) {
      const src = readFileSync(new URL(`../src/mcp/${f}`, import.meta.url), 'utf8')
      expect(src).not.toContain('console.log')
      expect(src).not.toContain('process.stdout')
    }
  })
})
