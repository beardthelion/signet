/**
 * Owner-only writes for decrypted state. `signet pull` and session hydration
 * drop plaintext on disk, so the directory is 0700 and each file is 0600.
 * An existing target directory (or a subdirectory inside it) that lets group
 * or other users in is refused, not silently tightened: signet never writes
 * plaintext into a shared place.
 */

import { randomBytes } from 'node:crypto'
import { chmod, lstat, mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'

const DIR_MODE = 0o700
const FILE_MODE = 0o600

function octal(mode: number): string {
  return (mode & 0o777).toString(8).padStart(3, '0')
}

async function lstatOrNull(path: string) {
  try {
    return await lstat(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * Make `dir` exist as an owner-only (0700) directory, or refuse when it is
 * not a directory (a file, a symlink) or is reachable by group or other users
 * (any 077 bit).
 */
export async function ensureOwnerOnlyDir(dir: string): Promise<void> {
  try {
    await mkdir(dir, { recursive: true, mode: DIR_MODE })
  } catch (err) {
    // An existing non-directory (file, symlink) makes mkdir throw EEXIST; the
    // lstat below reports it with the signet-specific refusal.
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
  }
  const st = await lstat(dir)
  if (!st.isDirectory()) {
    throw new Error(`refusing to write plaintext: ${dir} is not a directory`)
  }
  const mode = st.mode & 0o777
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `refusing to write plaintext into ${dir}: mode ${octal(mode)} lets other users read it - ` +
        `run \`chmod 700 ${dir}\` and try again`,
    )
  }
  // A restrictive umask can drop owner bits on a directory just created; the
  // group/other check passed, so asserting 0700 is safe.
  if (mode !== DIR_MODE) await chmod(dir, DIR_MODE)
}

function safeParts(rel: string): string[] {
  const parts = rel.split('/')
  if (
    parts.length === 0 ||
    parts.some(p => p === '' || p === '.' || p === '..' || p.includes('\\'))
  ) {
    throw new Error(`refusing to write outside the target directory: ${JSON.stringify(rel)}`)
  }
  return parts
}

/**
 * Write every `relPath -> content` under `root` as plaintext only the owner
 * can read: directories are 0700 and files are 0600. Each file goes through
 * a 0600 temp file in the destination directory and is renamed into place,
 * so a crash never leaves a half-written or briefly readable file. A
 * symlink or other non-regular file at a destination is refused.
 *
 * All paths and directories are checked before the first file is written,
 * so a refusal leaves no plaintext behind.
 */
export async function writePlaintextFiles(
  root: string,
  files: Record<string, string>,
): Promise<void> {
  const dests: Array<[string, string]> = []
  await ensureOwnerOnlyDir(root)
  for (const [rel, content] of Object.entries(files)) {
    const parts = safeParts(rel)
    let dir = root
    for (const part of parts.slice(0, -1)) {
      dir = join(dir, part)
      await ensureOwnerOnlyDir(dir)
    }
    const dest = join(dir, parts[parts.length - 1]!)
    const existing = await lstatOrNull(dest)
    if (existing && !existing.isFile()) {
      throw new Error(`refusing to overwrite ${dest}: it is not a regular file`)
    }
    dests.push([dest, content])
  }
  for (const [dest, content] of dests) {
    const tmp = join(
      dirname(dest),
      `.${basename(dest)}.signet-${randomBytes(6).toString('hex')}.tmp`,
    )
    try {
      await writeFile(tmp, content, { mode: FILE_MODE })
      // writeFile's mode applies only on create; re-assert before the rename.
      await chmod(tmp, FILE_MODE)
      await rename(tmp, dest)
    } catch (err) {
      await rm(tmp, { force: true })
      throw err
    }
  }
}
