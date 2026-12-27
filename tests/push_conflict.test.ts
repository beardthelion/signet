/**
 * Concurrent-writer guard for `signet push`, end to end through the CLI.
 *
 * Two machines share one signet. Both pull the same state and edit the same
 * entry. The first machine's push succeeds; the second machine's push must
 * fail with a clear conflict error, upload nothing, and leave its own files
 * and custody floor untouched. Pulling the newer state into a separate
 * directory, merging, and pushing again then succeeds.
 *
 * Also checks that `signet init` records its first manifest seq in custody,
 * so the first guarded push after init is not a false conflict.
 */

import { describe, expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const BUN = process.execPath
const scratch = () => mkdtempSync(join(tmpdir(), 'signet-conflict-'))

function childEnv(extra: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v === 'string') env[k] = v
  }
  delete env.SIGNET_PASSPHRASE
  delete env.SIGNET_EXPORT_PASSPHRASE
  return {
    ...env,
    STORE: 'fs',
    SIGNET_MODE: 'local',
    SIGNET_CUSTODY: 'file',
    SIGNET_CAP_ENTRY: '65536',
    SIGNET_CAP_MEMORY: '262144',
    SIGNET_CAP_CONFIG: '262144',
    SIGNET_CAP_SESSIONS: '262144',
    SIGNET_CAP_GRANTS: '65536',
    SIGNET_CAP_IDENTITY: '65536',
    SIGNET_CAP_TOTAL: '1048576',
    SIGNET_MAX_BODY_BYTES: '8388608',
    ...extra,
  }
}

async function runCli(
  args: string[],
  env: Record<string, string>,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn([BUN, 'run', 'bin/signet.ts', ...args], {
    cwd: REPO,
    env,
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const [code, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ])
  return { code, stdout, stderr }
}

async function startServer(dataDir: string): Promise<{ port: string; kill: () => void }> {
  const script =
    `const { handleRequest } = await import(${JSON.stringify(pathToFileURL(join(REPO, 'src/server/handler.ts')).href)})\n` +
    `const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: handleRequest })\n` +
    `console.log('conflict-server:' + server.port)\n`
  const proc = Bun.spawn([BUN, '-e', script], {
    cwd: REPO,
    env: childEnv({ SIGNET_DATA_DIR: dataDir }),
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const reader = proc.stdout.getReader()
  let out = ''
  const deadline = Date.now() + 15_000
  while (!out.includes('conflict-server:') && Date.now() < deadline) {
    const { value, done } = await reader.read()
    if (done) break
    out += new TextDecoder().decode(value)
  }
  reader.releaseLock()
  const port = /conflict-server:(\d+)/.exec(out)?.[1]
  if (!port) {
    proc.kill()
    throw new Error(`server printed no port: ${out}`)
  }
  return { port, kill: () => proc.kill() }
}

type StoredCustody = { manifestSeqs: Record<string, number> }

describe('signet push conflict guard (CLI)', () => {
  test('a second machine gets a clear conflict error and recovers after pull', async () => {
    const base = scratch()
    const dataDir = join(base, 'store')
    const server = await startServer(dataDir)
    try {
      const url = `http://127.0.0.1:${server.port}`
      const homeA = join(base, 'home-a')
      const homeB = join(base, 'home-b')
      const envA = childEnv({ SIGNET_URL: url, SIGNET_HOME: homeA, SIGNET_DATA_DIR: dataDir })
      const envB = childEnv({ SIGNET_URL: url, SIGNET_HOME: homeB, SIGNET_DATA_DIR: dataDir })
      const custody = (home: string) =>
        JSON.parse(readFileSync(join(home, 'custody.json'), 'utf8')) as StoredCustody

      const init = await runCli(['init'], envA)
      if (init.code !== 0) console.error(init.stderr)
      expect(init.code).toBe(0)
      // init records the first manifest seq so the first push is not a conflict.
      expect(Object.values(custody(homeA).manifestSeqs)).toEqual([1])

      const dirA = join(base, 'state-a')
      mkdirSync(join(dirA, 'memory'), { recursive: true })
      writeFileSync(join(dirA, 'memory', 'note.md'), 'v1\n')
      const firstPush = await runCli(['push', dirA], envA)
      if (firstPush.code !== 0) console.error(firstPush.stderr)
      expect(firstPush.code).toBe(0)
      expect(firstPush.stdout).toContain('manifest seq 2')

      // Machine B gets custody and state from the first machine.
      const bundle = join(base, 'bundle.json')
      const exported = await runCli(['export', bundle], {
        ...envA,
        SIGNET_EXPORT_PASSPHRASE: 'bundle-pass',
      })
      if (exported.code !== 0) console.error(exported.stderr)
      expect(exported.code).toBe(0)

      const imported = await runCli(['import', bundle], {
        ...envB,
        SIGNET_EXPORT_PASSPHRASE: 'bundle-pass',
      })
      if (imported.code !== 0) console.error(imported.stderr)
      expect(imported.code).toBe(0)

      const dirB = join(base, 'state-b')
      const pullB = await runCli(['pull', dirB], envB)
      if (pullB.code !== 0) console.error(pullB.stderr)
      expect(pullB.code).toBe(0)
      expect(readFileSync(join(dirB, 'memory', 'note.md'), 'utf8')).toBe('v1\n')
      expect(Object.values(custody(homeB).manifestSeqs)).toEqual([2])

      // Both machines edit the same entry. A pushes first.
      writeFileSync(join(dirA, 'memory', 'note.md'), 'from A\n')
      writeFileSync(join(dirB, 'memory', 'note.md'), 'from B\n')
      const pushA = await runCli(['push', dirA], envA)
      if (pushA.code !== 0) console.error(pushA.stderr)
      expect(pushA.code).toBe(0)
      expect(pushA.stdout).toContain('manifest seq 3')

      // B's push conflicts instead of overwriting A's entry.
      const conflict = await runCli(['push', dirB], envB)
      expect(conflict.code).toBe(1)
      expect(conflict.stderr).toContain('push conflict')
      expect(conflict.stderr).toContain('seq 2')
      expect(conflict.stderr).toContain('seq 3')
      expect(conflict.stderr).toMatch(/nothing was uploaded/)
      // B's local file is untouched, and the conflict did not move B's floor.
      expect(readFileSync(join(dirB, 'memory', 'note.md'), 'utf8')).toBe('from B\n')
      expect(Object.values(custody(homeB).manifestSeqs)).toEqual([2])

      const check = join(base, 'check')
      const pullCheck = await runCli(['pull', check], envA)
      if (pullCheck.code !== 0) console.error(pullCheck.stderr)
      expect(pullCheck.code).toBe(0)
      expect(readFileSync(join(check, 'memory', 'note.md'), 'utf8')).toBe('from A\n')

      // Recovery: pull the newer state into a separate dir, merge, push.
      const remoteB = join(base, 'remote-b')
      const pullRemote = await runCli(['pull', remoteB], envB)
      if (pullRemote.code !== 0) console.error(pullRemote.stderr)
      expect(pullRemote.code).toBe(0)
      expect(readFileSync(join(remoteB, 'memory', 'note.md'), 'utf8')).toBe('from A\n')
      expect(Object.values(custody(homeB).manifestSeqs)).toEqual([3])

      writeFileSync(join(dirB, 'memory', 'note.md'), 'from A + B\n')
      const pushMerged = await runCli(['push', dirB], envB)
      if (pushMerged.code !== 0) console.error(pushMerged.stderr)
      expect(pushMerged.code).toBe(0)
      expect(pushMerged.stdout).toContain('manifest seq 4')

      const final = join(base, 'final')
      const pullFinal = await runCli(['pull', final], envA)
      if (pullFinal.code !== 0) console.error(pullFinal.stderr)
      expect(pullFinal.code).toBe(0)
      expect(readFileSync(join(final, 'memory', 'note.md'), 'utf8')).toBe('from A + B\n')
    } finally {
      server.kill()
    }
  }, 120_000)

  test('a push that replaces an existing key prints an overwrite warning', async () => {
    const base = scratch()
    const dataDir = join(base, 'store')
    const server = await startServer(dataDir)
    try {
      const url = `http://127.0.0.1:${server.port}`
      const home = join(base, 'home')
      const env = childEnv({ SIGNET_URL: url, SIGNET_HOME: home, SIGNET_DATA_DIR: dataDir })
      const init = await runCli(['init'], env)
      if (init.code !== 0) console.error(init.stderr)
      expect(init.code).toBe(0)

      const dir = join(base, 'state')
      mkdirSync(join(dir, 'memory'), { recursive: true })
      writeFileSync(join(dir, 'memory', 'note.md'), 'v1\n')
      const first = await runCli(['push', dir], env)
      if (first.code !== 0) console.error(first.stderr)
      expect(first.code).toBe(0)
      expect(first.stderr).not.toContain('replaces the value')

      // Replacing the stored value with a different one warns and names the key.
      writeFileSync(join(dir, 'memory', 'note.md'), 'v2\n')
      const second = await runCli(['push', dir], env)
      if (second.code !== 0) console.error(second.stderr)
      expect(second.code).toBe(0)
      expect(second.stdout).toContain('manifest seq 3')
      expect(second.stderr).toContain(
        'warning: this push replaces the value of 1 existing key: memory/note.md',
      )

      // Pushing the same value again, or adding a new key, is not an overwrite.
      const same = await runCli(['push', dir], env)
      expect(same.code).toBe(0)
      expect(same.stderr).not.toContain('replaces the value')
      writeFileSync(join(dir, 'memory', 'other.md'), 'other\n')
      const added = await runCli(['push', dir], env)
      if (added.code !== 0) console.error(added.stderr)
      expect(added.code).toBe(0)
      expect(added.stderr).not.toContain('replaces the value')

      const check = join(base, 'check')
      const pull = await runCli(['pull', check], env)
      if (pull.code !== 0) console.error(pull.stderr)
      expect(pull.code).toBe(0)
      expect(readFileSync(join(check, 'memory', 'note.md'), 'utf8')).toBe('v2\n')
      expect(readFileSync(join(check, 'memory', 'other.md'), 'utf8')).toBe('other\n')
    } finally {
      server.kill()
    }
  }, 120_000)
})
