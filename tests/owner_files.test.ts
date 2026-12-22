/**
 * Owner-only plaintext output for `signet pull` and session hydration.
 *
 * The helper tests cover the policy: 0600 files in 0700 directories, refusal
 * of an existing group- or world-readable directory (root or nested) before
 * any plaintext is written, replacement of a loose file, symlink refusal, and
 * path traversal. The CLI test drives the real `signet pull` and
 * `signet session pull` commands against a spawned reference server to prove
 * both commands use the helper.
 */

import { describe, expect, test } from 'bun:test'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { ensureOwnerOnlyDir, writePlaintextFiles } from '../src/client/owner_files.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const BUN = process.execPath

const mode = (path: string) => statSync(path).mode & 0o777
const scratch = () => mkdtempSync(join(tmpdir(), 'signet-owner-'))

describe('owner-only plaintext files', () => {
  test('writes files 0600 inside a 0700 tree, including nested directories', async () => {
    const root = join(scratch(), 'out')
    await writePlaintextFiles(root, {
      'memory/a.md': 'alpha\n',
      'memory/deep/b.md': 'beta\n',
      'config/settings.json': '{}\n',
    })
    expect(mode(root)).toBe(0o700)
    expect(mode(join(root, 'memory'))).toBe(0o700)
    expect(mode(join(root, 'memory', 'deep'))).toBe(0o700)
    expect(mode(join(root, 'config'))).toBe(0o700)
    expect(mode(join(root, 'memory', 'a.md'))).toBe(0o600)
    expect(mode(join(root, 'memory', 'deep', 'b.md'))).toBe(0o600)
    expect(mode(join(root, 'config', 'settings.json'))).toBe(0o600)
    expect(readFileSync(join(root, 'memory', 'deep', 'b.md'), 'utf8')).toBe('beta\n')
  })

  test('refuses a group- or world-readable target before writing anything', async () => {
    const root = join(scratch(), 'shared')
    mkdirSync(root, { mode: 0o755 })
    chmodSync(root, 0o755)
    await expect(writePlaintextFiles(root, { 'memory/a.md': 'secret\n' })).rejects.toThrow(
      /refusing to write plaintext.*chmod 700/,
    )
    expect(existsSync(join(root, 'memory', 'a.md'))).toBe(false)
    // The existing directory is left as the user chose it, not tightened.
    expect(mode(root)).toBe(0o755)

    chmodSync(root, 0o750)
    await expect(writePlaintextFiles(root, { 'memory/a.md': 'secret\n' })).rejects.toThrow(
      /mode 750/,
    )
    expect(existsSync(join(root, 'memory'))).toBe(false)
  })

  test('refuses a shared subdirectory inside the target and writes no other file', async () => {
    const root = join(scratch(), 'out')
    mkdirSync(join(root, 'memory'), { recursive: true, mode: 0o700 })
    chmodSync(root, 0o700)
    chmodSync(join(root, 'memory'), 0o755)
    await expect(
      writePlaintextFiles(root, {
        'config/settings.json': '{}\n',
        'memory/a.md': 'secret\n',
      }),
    ).rejects.toThrow(/refusing to write plaintext into .*memory.*chmod 700/)
    // config was validated first, but no file is written before all checks pass.
    expect(existsSync(join(root, 'config', 'settings.json'))).toBe(false)
    expect(existsSync(join(root, 'memory', 'a.md'))).toBe(false)
    expect(mode(join(root, 'memory'))).toBe(0o755)
  })

  test('replaces an existing world-readable file with a 0600 file', async () => {
    const root = join(scratch(), 'out')
    mkdirSync(root, { mode: 0o700 })
    chmodSync(root, 0o700)
    writeFileSync(join(root, 'a.md'), 'old\n')
    chmodSync(join(root, 'a.md'), 0o644)
    await writePlaintextFiles(root, { 'a.md': 'new\n' })
    expect(mode(join(root, 'a.md'))).toBe(0o600)
    expect(readFileSync(join(root, 'a.md'), 'utf8')).toBe('new\n')
    // Atomic temp-and-rename leaves no temp files behind.
    expect(readdirSync(root)).toEqual(['a.md'])
  })

  test('refuses path traversal and empty path segments', async () => {
    const base = scratch()
    const root = join(base, 'out')
    mkdirSync(root, { mode: 0o700 })
    chmodSync(root, 0o700)
    for (const bad of [
      '../escape.md',
      'memory/../../escape.md',
      '/etc/passwd',
      'memory//a.md',
      '',
    ]) {
      await expect(writePlaintextFiles(root, { [bad]: 'x' })).rejects.toThrow(
        /refusing to write outside the target directory/,
      )
    }
    expect(existsSync(join(base, 'escape.md'))).toBe(false)
  })

  test.skipIf(process.platform === 'win32')(
    'refuses a symlink destination without touching its target',
    async () => {
      const base = scratch()
      const root = join(base, 'out')
      mkdirSync(root, { mode: 0o700 })
      chmodSync(root, 0o700)
      const outside = join(base, 'outside.txt')
      writeFileSync(outside, 'original\n')
      chmodSync(outside, 0o644)
      symlinkSync(outside, join(root, 'a.md'))
      await expect(writePlaintextFiles(root, { 'a.md': 'secret\n' })).rejects.toThrow(
        /not a regular file/,
      )
      expect(readFileSync(outside, 'utf8')).toBe('original\n')
      expect(mode(outside)).toBe(0o644)
    },
  )

  test('ensureOwnerOnlyDir tightens an owner-only directory and refuses a file', async () => {
    const base = scratch()
    const dir = join(base, 'only-owner')
    mkdirSync(dir, { mode: 0o500 })
    chmodSync(dir, 0o500)
    await ensureOwnerOnlyDir(dir)
    expect(mode(dir)).toBe(0o700)

    const file = join(base, 'plain.txt')
    writeFileSync(file, 'x\n')
    await expect(ensureOwnerOnlyDir(file)).rejects.toThrow(/not a directory/)
  })
})

// ─── CLI wiring: signet pull + signet session pull ──────────────────────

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

describe('signet pull and session pull write owner-only (CLI)', () => {
  test('pull and session pull write 0600 files in 0700 dirs and refuse shared targets', async () => {
    const base = scratch()
    const dataDir = join(base, 'store')
    const script =
      `const { handleRequest } = await import(${JSON.stringify(pathToFileURL(join(REPO, 'src/server/handler.ts')).href)})\n` +
      `const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: handleRequest })\n` +
      `console.log('owner-files-server:' + server.port)\n`
    const server = Bun.spawn([BUN, '-e', script], {
      cwd: REPO,
      env: childEnv({ SIGNET_DATA_DIR: dataDir }),
      stdout: 'pipe',
      stderr: 'pipe',
    })
    try {
      const reader = server.stdout.getReader()
      let banner = ''
      const deadline = Date.now() + 15_000
      while (!banner.includes('owner-files-server:') && Date.now() < deadline) {
        const { value, done } = await reader.read()
        if (done) break
        banner += new TextDecoder().decode(value)
      }
      reader.releaseLock()
      const port = /owner-files-server:(\d+)/.exec(banner)?.[1]
      expect(port).toBeTruthy()

      const env = childEnv({
        SIGNET_URL: `http://127.0.0.1:${port}`,
        SIGNET_HOME: join(base, 'home'),
        SIGNET_DATA_DIR: dataDir,
      })

      const init = await runCli(['init'], env)
      if (init.code !== 0) console.error(init.stderr)
      expect(init.code).toBe(0)

      const stateSrc = join(base, 'state-src')
      mkdirSync(join(stateSrc, 'memory'), { recursive: true })
      writeFileSync(join(stateSrc, 'memory', 'a.md'), 'hello owner\n')
      const push = await runCli(['push', stateSrc], env)
      if (push.code !== 0) console.error(push.stderr)
      expect(push.code).toBe(0)

      // New target: created 0700, files 0600, content intact.
      const out = join(base, 'out')
      const pull = await runCli(['pull', out], env)
      if (pull.code !== 0) console.error(pull.stderr)
      expect(pull.code).toBe(0)
      expect(mode(out)).toBe(0o700)
      expect(mode(join(out, 'memory'))).toBe(0o700)
      expect(mode(join(out, 'memory', 'a.md'))).toBe(0o600)
      expect(readFileSync(join(out, 'memory', 'a.md'), 'utf8')).toBe('hello owner\n')

      // Shared target: refused, and nothing is written.
      const shared = join(base, 'shared-out')
      mkdirSync(shared, { mode: 0o755 })
      chmodSync(shared, 0o755)
      const refused = await runCli(['pull', shared], env)
      expect(refused.code).toBe(1)
      expect(refused.stderr).toMatch(/refusing to write plaintext.*chmod 700/)
      expect(existsSync(join(shared, 'memory'))).toBe(false)

      // Session hydration goes through the same owner-only writer.
      const sessionSrc = join(base, 'session-src')
      mkdirSync(sessionSrc)
      writeFileSync(join(sessionSrc, 'session.json'), '{"session_id":"s1"}\n')
      writeFileSync(join(sessionSrc, 'transcript.json'), '{"messages":[]}\n')
      const spush = await runCli(['session', 'push', 's1', sessionSrc], env)
      if (spush.code !== 0) console.error(spush.stderr)
      expect(spush.code).toBe(0)

      const sessOut = join(base, 'session-out')
      const spull = await runCli(['session', 'pull', 's1', sessOut], env)
      if (spull.code !== 0) console.error(spull.stderr)
      expect(spull.code).toBe(0)
      expect(mode(sessOut)).toBe(0o700)
      for (const name of ['session.json', 'transcript.json']) {
        expect(mode(join(sessOut, name))).toBe(0o600)
      }
      expect(readFileSync(join(sessOut, 'transcript.json'), 'utf8')).toBe('{"messages":[]}\n')

      const srefused = await runCli(['session', 'pull', 's1', shared], env)
      expect(srefused.code).toBe(1)
      expect(srefused.stderr).toMatch(/refusing to write plaintext.*chmod 700/)
      expect(existsSync(join(shared, 'session.json'))).toBe(false)
    } finally {
      server.kill()
    }
  }, 120_000)
})
