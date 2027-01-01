# Recovery runbook

Three failures need a runbook: custody loss, anti-rollback lockout, and a
leaked passphrase. They have very different endings.

## Custody loss is passport loss

Custody holds the seed and the passphrase. It lives in the OS keychain when
one is available (macOS keychain, Linux Secret Service), else in
`~/.signet/custody.json` (0600). If it is lost with no backup, the passport
is mathematically unrecoverable. Set `SIGNET_CUSTODY=file` to force the file.
The server is crypto-blind by design: nothing it stores can be decrypted
without the passphrase, and no admin path can mint a new one.

Prevention is the whole answer:

```sh
signet export ~/signet-custody-backup.json   # prompted for an export passphrase
```

Keep the bundle AND its passphrase on a second device or in a password
manager. A backup that lives only on the machine it backs up is not a
backup. Re-export after `signet rotate` so the bundle carries the current
attestation chain.

## Restore custody on a machine

```sh
signet import ~/signet-custody-backup.json   # prompted for the export passphrase
signet pull <dir>                            # should list your namespace seq + entries
```

`import` refuses to overwrite existing custody unless `--force`. The
restored custody carries the anti-rollback cursor too, so a pull verifies
against the manifest seq the export saw.

To test without touching real custody, point `SIGNET_HOME` at a scratch
dir (this is also the recommended drill):

```sh
SIGNET_HOME=/tmp/drill signet import ~/signet-custody-backup.json
SIGNET_HOME=/tmp/drill signet pull /tmp/drill-out
```

Verified 2026-09-26: import + pull round-trips a full signet (DID, seq,
all sections, decrypted memory content).

## Push conflict (another device wrote first)

`signet push` and the write tools of `signet mcp` refuse to upload when
the store's manifest seq is not the seq this machine or process last
verified. This happens when another device pushed after this machine's
last pull or push. The command or tool prints a conflict error with both
sequence numbers and writes nothing: the store and the other device's
state are unchanged.

From `signet mcp`, the tool error tells the model to re-read the signet,
reapply the change, then retry. Call `signet_recall` first: the pull
adopts the newer manifest seq, so the next write passes the guard. A
retry without the re-read conflicts again. The guarded write tools are
`signet_save`, `signet_learn`, `signet_delete`, `signet_config_set`,
`signet_grant_record`, and `signet_session_push`.

To resolve it from the CLI:

1. Pull the newer state into a separate directory: `signet pull <remote-dir>`.
   Do not pull over your edited directory yet; a pull replaces files.
2. Compare `<remote-dir>` with your state and merge the changes you want
   to keep.
3. Run `signet push <your-dir>` again. The pull moved this machine's
   sequence floor to the store's seq, so the push now succeeds.

The store keeps the other device's entries until your merged push replaces
the keys you changed. The same conflict error appears when two pushes race
and the second writer finds the store at a newer seq.

## Push overwrite warning

`signet push <dir>` prints a warning to stderr before it uploads when an
entry in `<dir>` replaces a different value stored under the same key:

```
warning: this push replaces the value of 1 existing key: memory/note.md
```

The warning lists every replaced key. The push still finishes, and the store
keeps the new value. The check decrypts the stored value and compares it
with the local value, so these cases do not warn:

- a new key that the store does not hold yet
- a key with the same value as the stored value (the push leaves it unchanged)
- a key removed by a deletion

A guarded push that conflicts warns about nothing, because it uploads
nothing.

## Anti-rollback lockout (store restored from an older backup)

The client persists the highest manifest seq it has verified
(`manifestSeqs` in custody). If the server store is ever restored from an
older backup, or rebuilt from a partial snapshot, the remote manifest seq
is lower than the client's floor and every pull/push fails closed with an
integrity error. That refusal is correct: a seq that goes backwards is
indistinguishable from a server-side rollback attack.

When you have confirmed the older store state is what you actually want
(for example, the live store was wiped and the only copy is an older
filesystem backup), the recovery is a deliberate floor reset plus a
signed republish:

1. Back up custody first: `cp ~/.signet/custody.json ~/.signet/custody.json.bak`.
   With the keychain backend there is no file to edit; run these steps in
   file mode instead. `signet export <bundle>`, then
   `SIGNET_CUSTODY=file signet import <bundle>`, edit the file, and import it
   back (or keep using file mode).
2. Inspect the remote content with floor-free custody: `SIGNET_HOME=/tmp/x`
   + import your bundle, then edit `/tmp/x/custody.json` and set the
   `manifestSeqs` entry for your namespace to `0`. Pull and review that
   the remote state is what you intend to keep.
3. Apply the same `manifestSeqs` reset in real `~/.signet/custody.json`
   (set the namespace's seq to `0`, or delete the key).
4. `signet pull <dir>` (verifies the older manifest, adopts its seq as
   the new floor), then `signet push <dir>` to republish. The push
   mints a new manifest at the remote's seq + 1, signed by your key, so
   the record stays honest: seq jumps back once, by holder decision,
   then continues forward.
5. If other writers pushed while the store was rolled back, those writes
   are gone from the remote but live in other clients' state. Re-push
   from whichever device still holds the newer local copies.

Lowering `manifestSeqs` by hand is a deliberate holder action, not a
routine fix: do it only after confirming the remote manifest verifies
and the content is what you want. Custody bundles carry `manifestSeqs`,
so an imported backup has the same floor as the export-time custody and
will hit the same lockout until it is reset.

## Re-key after a leaked passphrase

All entries share one encryption key derived from the passphrase (SN-031).
If the passphrase leaks, run `signet rekey` on a trusted machine that has
custody. The command does three things in one publish (SN-104):

1. Generates a new passphrase and derives a new encryption key.
2. Decrypts every current entry, re-encrypts it under the new key, and
   publishes the next manifest over the new ciphertext hashes.
3. Rotates the signing key (SN-050/051) and signs the new manifest with the
   successor key. The old signing key retires at the server.

```sh
signet rekey
```

The command prints the new passphrase once. Save it as you would a new
passport. It saves the prepared secrets in custody before the upload and
promotes them once the new manifest is confirmed, then presents the new
chain to the server. The namespace stays bound to the genesis DID.

### If a re-key stops part-way

Re-key is crash-safe. Before it uploads anything, `signet rekey` saves the
prepared re-key (the new passphrase, the successor signing key, and the
extended rotation chain) as `pendingRekey` in custody. The new manifest and
every entry land in one PUT, so the store never holds a mix of old-key and
new-key data. The active custody fields stay unchanged until the publish is
confirmed.

If the command is interrupted (a crash, a kill, a lost response, or a custody
save that fails after the upload), the next signet command resolves the
pending record against the store before it does anything else:

- The old state still verifies: the upload never reached the store. The
  pending record is dropped and the existing passphrase and signing key stay
  active. A note on stderr says so; no secret changed.
- The new state verifies: the upload did land. The pending secrets become
  active, the anti-rollback floor moves to the new manifest seq, and the new
  chain is presented, which retires the old signing key. If the command died
  before it printed the new passphrase, the recovery note prints it once on
  stderr. Save it, then export a fresh bundle.
- Neither state verifies (for example after tampering or a rollback): the
  command fails closed and leaves custody unchanged. Inspect the store before
  retrying. Do not delete `pendingRekey` by hand.

The pending record lives in custody under the same protection as the other
secrets. `signet export` during that window carries it in the bundle, so an
import on another device can finish the same recovery.

If `signet rekey` fails and prints `re-key did not finish`, run any signet
command online (for example `signet pull <dir>`) to reconcile the pending
record.

Limits and aftermath:

- The re-key moves the old signing key out of authority. The old key can no
  longer push or pull after the chain is presented.
- The old passphrase cannot decrypt the current entries or manifest.
- A finished re-key deletes the old ciphertext from the reference store.
  The re-key writes a new blob for every entry. After the new manifest
  commits, the server purges every blob the old manifest named that the new
  manifest dropped (`reclaim`), including the old entries. This does not
  depend on a list of the blob directory: the server deletes the blob paths
  the previous manifest named. When the store can list, the server also
  sweeps unreferenced blobs. If a delete, list, or manifest prune fails, the
  server logs `reclaim_failed` and writes a pending-reclaim marker
  (`ns/<slug>/reclaim.json`) with the paths still to delete. A retry worker
  retries the purge at server startup and on a timer. An authorized request
  for the namespace also retries it, so a marker is still found after a
  restart when the store cannot list keys. The manifest view and the PUT
  response carry `reclaimPending: true` while the purge is pending, and
  `signet push` and `signet rekey` print a warning then. The marker is removed
  only when the purge succeeds.
- The limit is backend history. A store or backend that keeps old versions
  still holds old ciphertext: an S3 bucket with versioning on keeps old
  versions until they are deleted, and backups or snapshots keep their
  copies. The S3 store reads the bucket's versioning state and reports
  `erasure: "retains"` when versioning is enabled or suspended, or when it
  cannot read the state. `signet rekey` prints a warning when it sees that.
  The server still tries to remove the old ciphertext: after the new manifest
  commits, it deletes every version and delete marker of each blob the old
  manifest named and the new manifest dropped. It also deletes every old
  version of the namespace manifest and keeps the current one, because old
  manifest versions keep old entry keys and ciphertext hashes. That needs
  these permissions on the bucket: `s3:GetBucketVersioning`,
  `s3:ListBucketVersions`, and `s3:DeleteObjectVersion`. If the policy denies
  version deletes, or Object Lock or MFA delete blocks them, the old versions
  stay. The server logs `reclaim_failed`, records a pending-reclaim marker,
  and retries the purge at startup, every `SIGNET_RECLAIM_RETRY_MS` (default
  60000), and when an authorized request touches the namespace.
  `reclaimPending: true` in the manifest view and in the PUT response tells
  the holder that old ciphertext is still waiting for purge.
  A bucket without versioning reports `erases`. To remove that exposure,
  allow version deletes, delete old versions in the bucket, or move to a
  fresh namespace and bucket.
- A re-key uploads every entry in one PUT. A signet larger than the server's
  request body cap (`SIGNET_MAX_BODY_BYTES`, 48 MiB by default) is refused
  with `payload_too_large`; nothing changes on the server.
- Another device that pushes between the read and the write gets a 409; the
  re-key re-reads and re-encrypts that entry too, up to 4 attempts.
- `signet rekey` refuses to run when `SIGNET_PASSPHRASE` is set, because that
  variable would shadow the newly saved custody passphrase.
- Unset `SIGNET_PASSPHRASE` and restart any running `signet mcp` process
  after the re-key; both hold the old key.

After the re-key:

1. Export a new custody bundle: `signet export <bundle>`. Old bundles carry
   the old passphrase and the old signing key and stop working.
2. On every other device, run `signet import <bundle> --force`, then pull
   once.
3. Rotate the leaked passphrase wherever it was used, if it was reused
   elsewhere.

If re-keying is not enough (for example, the signing key also leaked, or the
store keeps a long history of old blobs), start a new signet with
`signet init` and push your state into it.

## Rotation aftermath

`signet rotate` moves signing authority to a new DID via a published
attestation chain. Only the last DID in the chain has manifest authority.
The server refuses wire requests from every older key, and clients accept
only manifests signed by the terminal DID. `signet rotate` signs the
manifest it publishes with the new key, and saves the new key and the
extended chain in the custody of the device that ran the command.

Old devices' custody stops working. Their key is rotated out, and they
hold no copy of the new key. Their pull, push, and rotate now fail with
an integrity error.

To bring an old device back:

1. On the device that ran `signet rotate`, run
   `signet export <bundle>`.
2. On the old device, run `signet import <bundle> --force`.
3. Pull once so the entries and the manifest seq land in the new custody.

A custody backup taken before rotation also stops working for the same
reason: it carries the old key and no new chain. Discard it and import a
bundle exported after the rotation. Export a new backup after every
rotation so the bundle carries the current key and chain.
