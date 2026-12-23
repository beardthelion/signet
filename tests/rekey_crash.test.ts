/**
 * Crash recovery for `signet rekey` (SN-104), end to end through the CLI.
 *
 * A proxy in front of the reference server blocks a re-key PUT either before
 * it reaches the store or after the store has committed it. The test kills
 * the CLI process while it waits, then runs the next command and checks that
 * custody reconciles:
 *   - commit then kill: pending secrets are promoted, the new passphrase is
 *     printed once on stderr, and the old passphrase stops working;
 *   - kill before commit: the pending record is discarded and the old
 *     passphrase and signing key stay active.
 */

import { describe, expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const BUN = process.execPath
const HANDLER = pathToFileURL(join(REPO, 'src/server/handler.ts')).href

const scratch = () => mkdtempSync(join(tmpdir(), 'signet-rekey-crash-'))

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

type ProxyMode = 'before-put' | 'after-put'

type ProxyServer = {
  port: string
  arm: () => Promise<void>
  until: (marker: string, timeoutMs?: number) => Promise<string>
  kill: () => void
}

/**
 * Start a reference server in a child process with a PUT interceptor. In
 * `before-put` mode the PUT never reaches the handler; in `after-put` mode it
 * commits and the response is held back. Both print a marker the test waits
 * for before it kills the CLI.
 */
async function startProxy(mode: ProxyMode, dataDir: string): Promise<ProxyServer> {
  const script =
    `const { handleRequest } = await import(${JSON.stringify(HANDLER)})\n` +
    `const mode = ${JSON.stringify(mode)}\n` +
    `let armed = false\n` +
    `const server = Bun.serve({\n` +
    `  hostname: '127.0.0.1',\n` +
    `  port: 0,\n` +
    `  idleTimeout: 60,\n` +
    `  async fetch(req) {\n` +
    `    const url = new URL(req.url)\n` +
    `    if (url.pathname === '/__arm') {\n` +
    `      armed = true\n` +
    `      return new Response('armed')\n` +
    `    }\n` +
    `    if (armed && req.method === 'PUT' && url.pathname.startsWith('/signet/')) {\n` +
    `      if (mode === 'before-put') {\n` +
    `        console.log('rekey-proxy:blocked-before-put')\n` +
    `        await Bun.sleep(30000)\n` +
    `      }\n` +
    `      const res = await handleRequest(req)\n` +
    `      if (mode === 'after-put') {\n` +
    `        console.log('rekey-proxy:blocked-after-put')\n` +
    `        await Bun.sleep(30000)\n` +
    `      }\n` +
    `      return res\n` +
    `    }\n` +
    `    return handleRequest(req)\n` +
    `  },\n` +
    `})\n` +
    `console.log('rekey-proxy:port:' + server.port)\n` +
    `console.log('rekey-proxy:listening')\n`
  const proc = Bun.spawn([BUN, '-e', script], {
    cwd: REPO,
    env: childEnv({ SIGNET_DATA_DIR: dataDir }),
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const reader = proc.stdout.getReader()
  const decoder = new TextDecoder()
  let buf = ''
  const until = async (marker: string, timeoutMs = 15_000): Promise<string> => {
    const deadline = Date.now() + timeoutMs
    while (!buf.includes(marker)) {
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${marker}; server output: ${buf}`)
      }
      const { value, done } = await reader.read()
      if (done) throw new Error(`server stopped before ${marker}; output: ${buf}`)
      buf += decoder.decode(value, { stream: true })
    }
    return buf
  }
  await until('rekey-proxy:listening')
  const port = /rekey-proxy:port:(\d+)/.exec(buf)?.[1]
  if (!port) throw new Error(`proxy printed no port: ${buf}`)
  return {
    port,
    until,
    arm: async () => {
      const res = await fetch(`http://127.0.0.1:${port}/__arm`)
      if (!res.ok) throw new Error(`arming the proxy failed: ${res.status}`)
    },
    kill: () => proc.kill(),
  }
}

type StoredCustody = {
  passphrase: string
  pkcs8: string
  manifestSeqs: Record<string, number>
  pendingRekey?: { passphrase: string; pkcs8: string }
}

describe('signet rekey crash recovery (CLI)', () => {
  test('an interrupted re-key that reached the store is finished by the next command', async () => {
    const base = scratch()
    const dataDir = join(base, 'store')
    const home = join(base, 'home')
    const server = await startProxy('after-put', dataDir)
    try {
      const env = childEnv({
        SIGNET_URL: `http://127.0.0.1:${server.port}`,
        SIGNET_HOME: home,
        SIGNET_DATA_DIR: dataDir,
      })
      const custody = () =>
        JSON.parse(readFileSync(join(home, 'custody.json'), 'utf8')) as StoredCustody

      const init = await runCli(['init'], env)
      if (init.code !== 0) console.error(init.stderr)
      expect(init.code).toBe(0)

      const stateSrc = join(base, 'state-src')
      mkdirSync(join(stateSrc, 'memory'), { recursive: true })
      writeFileSync(join(stateSrc, 'memory', 'a.md'), 'alpha\n')
      const push = await runCli(['push', stateSrc], env)
      if (push.code !== 0) console.error(push.stderr)
      expect(push.code).toBe(0)
      const before = custody()
      await server.arm()

      const rekey = Bun.spawn([BUN, 'run', 'bin/signet.ts', 'rekey'], {
        cwd: REPO,
        env,
        stdout: 'pipe',
        stderr: 'pipe',
      })
      await server.until('rekey-proxy:blocked-after-put')
      process.kill(rekey.pid, 'SIGKILL')
      await rekey.exited

      const mid = custody()
      expect(mid.pendingRekey).toBeDefined()
      expect(mid.passphrase).toBe(before.passphrase)
      expect(mid.pendingRekey!.passphrase).not.toBe(before.passphrase)

      // The next command reconciles: promotes the pending re-key, prints the
      // new passphrase once on stderr, and pulls the data under it.
      const out = join(base, 'out')
      const pull = await runCli(['pull', out], env)
      if (pull.code !== 0) console.error(pull.stderr)
      expect(pull.code).toBe(0)
      expect(readFileSync(join(out, 'memory', 'a.md'), 'utf8')).toBe('alpha\n')
      expect(pull.stderr).toContain('interrupted re-key was completed')
      expect(pull.stderr).toContain(mid.pendingRekey!.passphrase)

      const after = custody()
      expect(after.pendingRekey).toBeUndefined()
      expect(after.passphrase).toBe(mid.pendingRekey!.passphrase)
      expect(after.pkcs8).toBe(mid.pendingRekey!.pkcs8)
      expect(Object.values(after.manifestSeqs)).toContain(3)

      // The old passphrase no longer decrypts the signet.
      const stale = await runCli(['pull', join(base, 'stale')], {
        ...env,
        SIGNET_PASSPHRASE: before.passphrase,
      })
      expect(stale.code).toBe(1)
    } finally {
      server.kill()
    }
  }, 120_000)

  test('an interrupted re-key that never reached the store is discarded by the next command', async () => {
    const base = scratch()
    const dataDir = join(base, 'store')
    const home = join(base, 'home')
    const server = await startProxy('before-put', dataDir)
    try {
      const env = childEnv({
        SIGNET_URL: `http://127.0.0.1:${server.port}`,
        SIGNET_HOME: home,
        SIGNET_DATA_DIR: dataDir,
      })
      const custody = () =>
        JSON.parse(readFileSync(join(home, 'custody.json'), 'utf8')) as StoredCustody

      const init = await runCli(['init'], env)
      if (init.code !== 0) console.error(init.stderr)
      expect(init.code).toBe(0)

      const stateSrc = join(base, 'state-src')
      mkdirSync(join(stateSrc, 'memory'), { recursive: true })
      writeFileSync(join(stateSrc, 'memory', 'a.md'), 'alpha\n')
      const push = await runCli(['push', stateSrc], env)
      if (push.code !== 0) console.error(push.stderr)
      expect(push.code).toBe(0)
      const before = custody()
      await server.arm()

      const rekey = Bun.spawn([BUN, 'run', 'bin/signet.ts', 'rekey'], {
        cwd: REPO,
        env,
        stdout: 'pipe',
        stderr: 'pipe',
      })
      await server.until('rekey-proxy:blocked-before-put')
      process.kill(rekey.pid, 'SIGKILL')
      await rekey.exited

      const mid = custody()
      expect(mid.pendingRekey).toBeDefined()
      expect(mid.passphrase).toBe(before.passphrase)

      // The next command finds the old state intact: it drops the pending
      // record, keeps the old secrets, and pulls under the old passphrase.
      const out = join(base, 'out')
      const pull = await runCli(['pull', out], env)
      if (pull.code !== 0) console.error(pull.stderr)
      expect(pull.code).toBe(0)
      expect(pull.stderr).toContain('interrupted re-key was not published')
      expect(pull.stderr).not.toContain('new passphrase')
      expect(readFileSync(join(out, 'memory', 'a.md'), 'utf8')).toBe('alpha\n')

      const after = custody()
      expect(after.pendingRekey).toBeUndefined()
      expect(after.passphrase).toBe(before.passphrase)
      expect(after.pkcs8).toBe(before.pkcs8)

      // The old passphrase and key still work.
      const again = await runCli(['pull', join(base, 'again')], env)
      if (again.code !== 0) console.error(again.stderr)
      expect(again.code).toBe(0)
    } finally {
      server.kill()
    }
  }, 120_000)
})
