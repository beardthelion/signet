# signet

Self-sovereign Signet: DID-rooted, end-to-end-encrypted, portable agent
state for people who code with AI.

A signet carries an agent's complete working state - memory, config, session
transcripts, permission grants, and identity - as ciphertext the store can
never read. Switching harnesses stops meaning starting over.

## What's here

- `spec/` - the Signet specification (`SPEC.md`), the conformance clause
  registry (`clauses.json`), the report schema, and shared test vectors
- `src/server/` - crypto-blind sync store (filesystem or S3 blob adapters)
- `src/client/` - signet client: crypto, DID identity, custody, secret scan
- `src/mcp/` - MCP adapter exposing the signet to existing harnesses
- `src/check/` - `signet-check` conformance checker
- `src/learn/` - learning capture: distills sessions into durable memory
- `bin/signet.ts` - the `signet` CLI (`init`, `push`, `pull`, `export`,
  `import`, `rotate`, `rekey`, `serve`, `mcp`)
- `bin/signet-check.ts` - the conformance checker CLI

## Quickstart

signet needs Bun 1.2 or newer. Node cannot run it.

```bash
bun install

# start a local crypto-blind store (loopback, single-machine mode)
SIGNET_DATA_DIR=./data bun run bin/signet.ts serve

# create a signet (generates a did:key, custody stays local)
bun run bin/signet.ts init

# write and read state
bun run bin/signet.ts push ./state-dir
bun run bin/signet.ts pull ./state-dir

# expose the signet to MCP-capable harnesses
bun run bin/signet.ts mcp

# check an implementation against the spec
bun run bin/signet-check.ts --target http://localhost:8080
```

## Concurrent pushes

`signet push <dir>` and the write tools of `signet mcp` check the manifest
sequence this machine last verified against the store before they upload.
If another machine pushed first, the command or tool returns a conflict
error and writes nothing. The error names both sequences: the one this
machine expected and the one the store holds.

The guarded MCP write tools are `signet_save`, `signet_learn`,
`signet_delete`, `signet_config_set`, `signet_grant_record`, and
`signet_session_push`.

To resolve a conflict from the CLI, pull the newer state into a separate
directory, merge it into your state, then push again:

```bash
signet pull ./remote-state
# merge ./remote-state into ./state-dir
signet push ./state-dir
```

From `signet mcp`, call `signet_recall` to read and adopt the newer state,
reapply your change, then call the same write tool again. A retry without a
re-read fails with the same conflict.

## Overwrite warning

`signet push <dir>` compares each entry it will upload with the stored
value. When an existing key would be replaced with a different value, the
command prints a warning to stderr and names the key:

```
warning: this push replaces the value of 1 existing key: memory/note.md
```

The push still finishes. A new key, an unchanged value, and a deletion do
not warn. See [docs/recovery.md](docs/recovery.md) for details.

## S3 store

Set `STORE=s3` to keep state in an S3-compatible bucket (Tigris, R2, AWS S3,
minio). Use a private bucket. The store holds ciphertext only, but a public
bucket still shows sizes and hashes.

```bash
export STORE=s3
export S3_BUCKET=signets            # required
export S3_ACCESS_KEY_ID=...         # required
export S3_SECRET_ACCESS_KEY=...     # required
export S3_REGION=auto               # optional, default "auto"
export S3_ENDPOINT=https://...      # optional; set it for R2, Tigris, minio
bun run bin/signet.ts serve
```

The server refuses to start when the bucket or either key is missing. Set
`S3_ENDPOINT` when the provider is not AWS.

### S3 versioning

A bucket with versioning on (or suspended) keeps old object versions. A
plain delete only adds a delete marker, so the S3 store reports
`erasure: "retains"` for that bucket, and `signet rekey` prints its warning.
After a write commits, the server deletes every version of each blob the new
manifest dropped. It also deletes every old version of the namespace
manifest and keeps only the current one, so old entry keys and hashes do not
stay in bucket history. This cleanup uses signed REST calls and needs these
permissions on the bucket:

- `s3:GetBucketVersioning` - read the bucket's versioning state. Without it,
  the store reports `retains` and its delete is a plain delete.
- `s3:ListBucketVersions` - list the versions of a purged blob or old
  manifest.
- `s3:DeleteObjectVersion` - delete each old version and delete marker.
- `s3:ListBucket` - list keys to sweep orphans and find pending-reclaim
  markers after a restart.

When the policy denies version deletes, or Object Lock or MFA delete blocks
them, the old versions stay. The server logs `reclaim_failed` and writes a
pending-reclaim marker in the namespace. It retries the purge at startup,
every `SIGNET_RECLAIM_RETRY_MS` (default 60000; 0 disables the timer), and
when an authorized request touches the namespace, so old ciphertext is removed
even when no later write happens or the store cannot list keys after a
restart. The manifest view and
the PUT response carry `reclaimPending: true` until the purge succeeds, and
`signet push` and `signet rekey` print a warning while it is pending. A
bucket without versioning reports `erases`.

## Posture

- The server is crypto-blind: it stores ciphertext, entry keys, sizes, and
  hashes. It never sees plaintext, passphrases, or private keys.
- Custody (the passphrase and the signing key) lives in the OS keychain when
  one is available, else in a `0600` file. `SIGNET_CUSTODY=file` forces the
  file.
- Identity is `did:key` (required) and `did:web` (optional). Key rotation uses
  signed successor attestations; the namespace stays bound to the genesis DID.
  If the passphrase leaks, `signet rekey` re-encrypts all state under a new
  passphrase and rotates the signing key (SN-104). After the re-key commits,
  the reference store purges the superseded ciphertext; a versioned S3
  bucket also loses its old versions when the policy allows it. A backend
  that keeps history (for example S3 versioning that blocks version deletes,
  or backups) can still hold old copies. Key loss is total loss.
- Self-hostable by default on your own hardware or a VPS. A hosted service is
  a later stage, not a dependency.
- Permission grants port as named records a consuming harness re-interprets
  and asks you to confirm. They are never silently applied.

## Development

```bash
bun test              # test suite
bun run type-check    # tsc --noEmit
bunx biome ci         # lint + format check
```

## Keychain smoke test

The unit tests drive the keychain drivers with fake tools. Run this once on
each real platform. Stop at the first step that does not print the stated
result.

1. The OS tool is on PATH: `command -v security` (macOS) or
   `command -v secret-tool` (Linux).
2. Use a scratch home, so real custody is not touched:

   ```bash
   export SIGNET_HOME=$(mktemp -d)
   ACCT=$(printf %s "$SIGNET_HOME" | shasum -a 256 | cut -d' ' -f1)  # sha256sum on Linux
   ```

3. `bun run bin/signet.ts init` - the `custody:` line names
   `macos-keychain` or `libsecret`, not a file path.
4. `test -e "$SIGNET_HOME/custody.json"` finds nothing.
5. The item is there:
   - macOS: `security find-generic-password -s signet -a "$ACCT" >/dev/null`
     exits 0.
   - Linux: `secret-tool lookup service signet account "$ACCT" >/dev/null`
     exits 0.
6. A read works: `SIGNET_EXPORT_PASSPHRASE=smoke bun run bin/signet.ts export /tmp/smoke.json` writes the bundle.
7. A second `init` refuses with `custody already exists` and exit code 1.
8. Delete the item, then `init` succeeds again:
   - macOS: `security delete-generic-password -s signet -a "$ACCT"`
   - Linux: `secret-tool clear service signet account "$ACCT"`
9. Clean up: `rm -rf "$SIGNET_HOME" /tmp/smoke.json`.

A locked keychain or a missing D-Bus session shows up here first, as an
`OS keychain read failed` or `write failed` error.

CI runs these steps on macOS and on Linux with a D-Bus session
(`.github/workflows/keychain-smoke.yml`).

## Two ways to consume a signet

**Bring your own harness.** Any MCP-capable agent (Devin, Cursor, Codex,
Claude Code, opencode) attaches to `signet mcp` and gets `signet_save`,
`signet_recall`, `signet_search`, and friends over stdio. Decryption and
signing happen in that local process; the store stays crypto-blind.

**Signet-native CLI.** The `beardthelion/fx` fork sources its settings,
sessions, permission grants, and learned memory straight from the signet
(`src/core/signet/`, same `spec/vectors/`). This is the deeper integration:
state capture is passive rather than tool-driven, and sessions distill into
durable memory at teardown. It is the reference for harness authors adding
native support.
