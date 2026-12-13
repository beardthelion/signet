/**
 * Fail fast and clearly when a CLI is run with Node.
 *
 * signet runs on Bun only. The store calls `Bun.serve` and `Bun.S3Client`,
 * and the CLI source is TypeScript that Bun runs as-is. Node cannot even
 * parse parts of it (type stripping rejects parameter properties), so a Node
 * run dies in a stack trace from deep inside `src/`. The launchers are plain
 * JavaScript, so they run before that parse and can name the real problem.
 */

export function requireBun(command) {
  if (typeof Bun !== 'undefined') return
  console.error(
    `signet requires Bun, not Node. You ran \`${command}\` with Node ${process.versions.node}.`,
  )
  console.error(
    'signet uses Bun-only APIs (Bun.serve, Bun.S3Client) and TypeScript the Node parser rejects.',
  )
  console.error(`Install Bun from https://bun.sh, then run: bun bin/${command}.ts <args>`)
  process.exit(1)
}
