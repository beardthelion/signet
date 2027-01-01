# Threat model

This page states what Signet protects, from whom, and what it does not
protect. It describes the reference implementation in this repository and
spec version `signet-spec/0.1` (draft). Clause ids such as SN-030 refer to
`spec/SPEC.md`.

Signet keeps an agent's working state in a store that holds ciphertext. The
store cannot read the state. The holder's machine holds the keys and the
plaintext.

## Assets

- **Signet state**: `memory/`, `config/`, `sessions/`, `grants/`, and
  `identity/` entries (SPEC §1). State includes session transcripts,
  learned facts, and settings.
- **Custody secrets**: the encryption passphrase and the holder signing key
  (Ed25519). Both live on the holder's machine only (SN-100).
- **Metadata**: namespace id, entry keys, sizes, ciphertext hashes,
  timestamps, and rotation attestations (SN-034).
- **Availability of the state**: the holder can read and update it, and can
  detect a rollback of the signed manifest.

## Trust boundary and actors

| Actor | Trust | What it can do |
| --- | --- | --- |
| Holder and holder machine | Trusted | Holds custody and plaintext. Runs the client, CLI, and MCP adapter. |
| Store (server, disk or S3 bucket, operator) | Untrusted for content | Sees only the SN-034 metadata. Can deny service, delay, or serve older state. |
| Network | Untrusted | Carries requests and responses. Loopback is the only default path; non-loopback binds need TLS (SN-091). |
| Other people and unauthenticated clients | Untrusted | Need a bearer token bound to an authorized DID for the namespace (SN-090). |
| Agent, harness, and model | Semitrusted | Receives plaintext by design when it reads the signet. Can write entries through the tools it is given. |
| Previous signing key holder | Authorized to rotate | Control of the previous key is the whole authorization for a rotation (SN-051). After a re-key presents its chain, the previous key is retired at the server (SN-104). |
| Previous passphrase holder | Untrusted | Can decrypt old ciphertext that a store or its backend history still keeps. Cannot decrypt state after `signet rekey` (SN-104). |

This model assumes the holder's machine and OS are not compromised, the OS
keychain works as designed, the Bun runtime and dependencies are not
subverted, and the holder keeps the passphrase and signing key secret.

## What Signet protects

### State confidentiality at the store

- Every entry is encrypted on the client before storage or transit (SN-030).
  The cipher is AES-256-GCM, with the entry key as associated data (AAD), so
  a blob cannot move to another key (SN-032). The code is in
  `src/client/crypto.ts`.
- The key is derived from the passphrase and a namespace-bound salt with
  scrypt (SN-031). A store sees no plaintext, no passphrase, and no derived
  key (SN-034). Server code has no decrypt path.
- Secrets live in the OS keychain or in a `0600` file under the signet home.
  `signet init` does not put secrets in workspace files, `.fx.json`, MCP
  config, or the store (SN-101). The export bundle is itself encrypted with
  an export passphrase (SN-102).
- The pre-encryption secret scan blocks common credential shapes in pushed
  entries and session chunks before encryption (SN-110). The default mode is
  `block`.

### Integrity and authenticity

- The GCM tag rejects a modified blob, a wrong key, and a wrong entry key
  (SN-032). Each fetched blob must match the ciphertext hash in the verified
  manifest before decryption (`fetchEntry` in `src/client/client.ts`).
- Each signet carries `identity/manifest.json`, signed by the holder with
  Ed25519 (SN-040). On read and write, the client checks the signature
  against the authorized DID, the genesis DID, the manifest sequence floor,
  and that a manifest re-presented at the same sequence is byte-identical
  (SN-041). It also rejects a namespace whose unsigned hashes view disagrees
  with the signed manifest.
- A tampered, unsigned, misordered, or rolled-back manifest fails closed.
  A corrupt custody document fails closed.
- Mirrored sessions fail closed on a missing chunk, a byte-count mismatch,
  or a sha256 mismatch (SN-023).

### Authorization and identity

- The namespace is derived from the genesis `did:key` and never changes
  (SN-010, SN-011). Names and entry keys are validated before any storage
  access, so traversal and unknown sections are refused (SN-012, SN-020,
  SN-021). Storage paths use a sha256 slug of the namespace.
- Every `/signet/` request needs a bearer token bound to an authorized DID
  (SN-090). The server issues single-use challenge nonces with a 120-second
  expiry and verifies an Ed25519 signature over a domain-separated message.
  Unauthenticated requests get 401; wrong-DID requests get 403.
- Rotation moves authority to the terminal DID of a valid attestation chain
  (SN-051, SN-052). Earlier keys, the genesis key included, lose wire
  authority. Forged, misordered, mis-linked, or oversized chains fail. The
  server re-verifies the stored chain on each authorization, so a tampered
  store cannot mint authority. A stored chain is only replaced by a strictly
  longer valid chain.

### Permission hygiene

- Grants are records under `grants/`. A consuming harness must ask the
  holder to confirm a grant before it honors it; there is no automatic
  grant-application path (SN-061). `signet_grant_record` records only
  holder-confirmed grants (SN-062).
- Permission-affecting keys (matching the SN-070 denylist) cannot be stored
  under `config/`.
- In this repository, the MCP tools enforce those rules: `save` and `delete`
  refuse `grants/` and `identity/` keys and the config denylist
  (`src/mcp/tools.ts`). The client push path enforces the grant and config
  rules too: `SignetClient.push` refuses any write or deletion under
  `grants/` and any denylisted `config/` key before it sends a request
  (SN-062, SN-070). Grants enter only through `SignetClient.recordGrant`,
  which requires a valid SN-060 record. A direct `signet push <dir>` or
  another client therefore cannot bypass these rules. SN-061 remains a duty
  of the consuming harness: the client stores grants as records and never
  applies them.

### Bounds and store/response hygiene

- Entry, section, and namespace caps are checked against the projected
  manifest before any write lands (SN-081). A stale write `base` returns 409
  with no partial commit (SN-083). The request body has a hard size cap
  (SN-081 and `src/server/index.ts`).
- The server logs only a fixed field set on refusal: caller DID, error code,
  status, and route. It does not log entry keys, ciphertext, or tokens
  (`src/server/handler.ts`).
- Error text chosen by the store is bounded and stripped of control
  characters before it enters a model's context through the MCP tools
  (`bounded` in `src/mcp/tools.ts`). Tool outputs have size caps.
- Rate limiting and map ceilings bound abuse of challenges, tokens, and
  request buckets (`src/server/ratelimit.ts`, `src/server/auth.ts`).

## What Signet does not protect

### Metadata and patterns leak to the store

SN-034 defines the leak boundary. A store sees:

- the namespace id, which embeds the public genesis DID;
- every entry key, so directory names and session ids;
- per-entry ciphertext size, ciphertext hash, and update timestamp;
- the manifest sequence number, entry count, and tombstones;
- rotation attestations and access patterns, including request timing;
- the caller's DID in server logs.

Note the deterministic nonce in SN-033. Encryption of the same plaintext
under the same key and entry key gives the same ciphertext. This enables
delta sync, but it tells an observer when two entries are byte-identical.
It also means the store keeps one blob for entries that share ciphertext.

### One passphrase key, no forward secrecy

All entries use one key derived from the passphrase and namespace (SN-031).
If the passphrase leaks, an attacker can decrypt every ciphertext they have,
including old ciphertext that the store kept. The store can keep old blobs:
the reference server removes blobs that the live manifest no longer names
after a commit (`reclaim` in `src/server/signet.ts`), but it cannot force a
store that keeps deleted bytes, or a backend that keeps history, to erase
them. A store whose delete keeps bytes reports `erasure: "retains"`, and
`signet rekey` prints a warning. The S3 adapter reads the bucket's
versioning state. A bucket with versioning enabled or suspended reports
`retains`, and so does a bucket whose versioning state cannot be read. A
bucket without versioning reports `erases`. The S3 delete then removes every
version and delete marker of the purged path with signed REST calls, and
reclaim prunes old manifest versions while keeping the current one. That
needs `s3:GetBucketVersioning`, `s3:ListBucketVersions`, and
`s3:DeleteObjectVersion`. When the policy or Object Lock blocks a version
delete, reclaim logs `reclaim_failed`, writes a pending-reclaim marker with
the storage paths still due, and retries at server startup, on a timer, and
when an authorized request touches the namespace. The manifest view and the
PUT response carry `reclaimPending: true` until the purge succeeds, so the
holder can see that old ciphertext is still pending.

Signing-key rotation replaces the signing key only. It does not derive a new
encryption key and does not re-encrypt existing entries (SN-050 to SN-053,
SN-031). For a leaked passphrase, `signet rekey` (SN-104) derives a new key
from a new passphrase, re-encrypts every entry and the manifest in one
publish, signs the new manifest with a successor signing key, and presents
the extended rotation chain so the old signing key retires. The old
passphrase cannot decrypt the current entries or manifest.

The limit is history. A re-key writes a new blob for every entry, and the
reference server purges the superseded blobs after the new manifest commits
(`reclaim`), so a filesystem store no longer holds ciphertext the old
passphrase can decrypt. A backend that keeps history does: an S3 bucket with
versioning on keeps old versions until they are deleted, and backups or
snapshots keep their copies. A store that reports `erasure: retains` keeps
deleted blobs, and `signet rekey` prints a warning for it.
On a versioned S3 bucket, the S3 store also deletes every old version of the
purged blobs and deletes every old version of the manifest, keeping only the
current one, when the bucket policy permits it. Old manifest versions keep
old entry keys and ciphertext hashes, so pruning them bounds that metadata
leak too. If the policy denies the version deletes, the old versions stay,
`erasure: "retains"` reports the store's behavior, and `reclaimPending: true`
reports that a purge is still pending. `docs/recovery.md` explains when to
start a new signet instead.

### Rotation retires the old manifest signing key

SN-052 removes wire authority from every key except the terminal DID of the
chain. Client manifest verification matches it: `authorizedDid()` in
`src/client/client.ts` accepts the genesis DID while no rotation chain is
present, and only the chain's terminal DID once a chain exists. A manifest
signed by a rotated-out key fails verification (SN-041). `rotate()` signs
the manifest it publishes with the successor key, so the holder's next
client can verify it.

### The store can deny, delay, roll back within limits, and hide

- **Availability**: the store can refuse, throttle, or drop requests. The
  store holds ciphertext only, so the holder cannot rebuild the signet from
  the store alone if the store loses data.
- **Rollback detection is local**: custody keeps the highest verified
  manifest sequence per namespace (`manifestSeqs`). A manifest with a lower
  sequence, or different bytes at the same sequence, is refused (SN-041).
  A client cannot prove that a newer manifest exists; the store can withhold
  it. A machine with a reset or missing floor can be given older valid
  state. `docs/recovery.md` describes the deliberate floor reset.
- **Forking**: the store cannot forge a manifest without a holder signing
  key. It can replay an older signed manifest that is above the client's
  floor, and it can serve different valid histories to different devices.

### Local machine compromise

- While the client runs, plaintext exists in process memory. A process that
  runs as the holder user can read memory, custody, and keychain items the
  user can open. The keychain protects custody at rest, not from code
  running as the holder.
- `SIGNET_PASSPHRASE` and `SIGNET_EXPORT_PASSPHRASE` are environment
  variables. Other processes of the same user can read process environment
  on common systems.
- On macOS, the `security` tool receives the stored secret as a command
  argument. It is briefly visible in the process list to the same user
  (`src/client/keychain.ts`).
- `signet pull` and `signet session pull` (hydration) write decrypted files
  owner-only: directories are `0700` and files are `0600`
  (`src/client/owner_files.ts`). A target directory, or a subdirectory in
  it, that is readable by group or other users (any `077` bit) is refused
  before any file is written, with no automatic mode change. A symlink or
  other non-regular file at a destination path is refused too. These files
  are still plaintext on disk: a process that runs as the holder user can
  read them, and any backup, sync tool, or copy you make keeps them as
  plaintext under the mode that tool gives them. Protect that directory as
  you protect the state itself.
- The exported custody bundle carries both secrets, the rotation chain, and
  the sequence floors (SN-102). It is encrypted with the export passphrase
  and written `0600`. A weak export passphrase, or a leaked one, exposes
  custody.
- Custody loss is total loss. There is no recovery path (SN-103).

### The secret scan is a seatbelt, not a guarantee

SN-110 requires a scan before encryption, and the reference client does it
(`src/client/secretscan.ts`). The scan is a set of regular expressions for
known token shapes and assignment patterns. It can miss credentials with
unusual formats. It does not look at metadata. The caller can weaken it with
`SIGNET_SCAN=warn` or turn it off with `SIGNET_SCAN=off`.

### Grant and config rules are not enforced by the server

The server sees only ciphertext and entry keys. It cannot tell whether an
entry is a grant or a config key, so it cannot enforce SN-061, SN-062, or
SN-070. In this repository the MCP tool layer and the client push path
enforce the grant and config write rules (SN-062, SN-070). A different
client implementation can still write any valid entry key under `config/`
or `grants/`, so the spec puts this duty on every client and the consuming
harness.

Stored content is data the model reads. Signet does not judge or sanitize
entry content, so a prompt-injection payload saved in memory or a session is
returned as normal content to the harness. Grants are records too: Signet
does not enforce the actions they describe and does not isolate agent
execution (SPEC §1).

### Sharing, concurrency, and deployment limits

- One holder governs a signet. There are no ACLs or sharing between holders
  (SPEC §1).
- Concurrent pushes on different keys merge through the stale-base retry
  (SN-083) when a client calls `push` without a precondition. `signet push`
  and the `signet mcp` write tools are stricter: they pass the manifest seq
  this machine or process last verified (the custody floor) as
  `expectedSeq`. If the store is at a different seq, the write fails with a
  conflict error and uploads nothing, so stale local state cannot overwrite
  another machine's newer state. The guarded MCP tools are `signet_save`,
  `signet_learn`, `signet_delete`, `signet_config_set`,
  `signet_grant_record`, and `signet_session_push`. The holder resolves a
  conflict by pulling the newer state into a separate directory (CLI),
  merging, then pushing again, or by recalling the newer state and
  reapplying the change (MCP) (`docs/recovery.md`). On the same key, an
  unguarded or direct client push still lets the later commit win.
  `signet push` prints a stderr warning that names each existing key whose
  stored value it replaces with a different value, but it does not refuse
  the write. Tombstones protect a delete from a push that was formed before
  the delete (SN-084).
- The reference server keeps nonces, bearer tokens, write locks, and rate
  limit buckets in memory. It targets one server instance. A restart drops
  tokens and nonces. Running more than one instance breaks the per-namespace
  write lock (SN-082) and the per-caller rate limit.
- `SIGNET_MODE=local` binds loopback only. A non-loopback bind needs
  `SIGNET_MODE=hosted` and TLS certificates (SN-091, SN-092). TLS
  termination, certificate validity, and proxy configuration are the
  operator's job. Local loopback HTTP protects payloads through entry
  encryption, but bearer tokens and metadata are not protected on that
  transport.
