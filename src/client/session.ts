/**
 * Custody -> SignetClient wiring, shared by the CLI (bin/signet.ts) and
 * the MCP adapter (src/mcp/server.ts). Both build the same client from the
 * same inputs: the custody-held secrets, SIGNET_URL, the
 * SIGNET_PASSPHRASE override, the SIGNET_SCAN policy, and the stored
 * SN-041 manifest seq. Keeping the wiring here means the two entrypoints
 * cannot drift on which env wins or how the seq is restored.
 *
 * Returns null only for "no custody on this machine" so callers keep their
 * own failure idiom (the CLI throws, the MCP server exits before the
 * transport exists). Anything else that fails - unreadable custody, an
 * invalid SIGNET_SCAN - throws.
 */

import { DEFAULT_URL } from '../types/defaults.ts'
import {
  SignetClient,
  SignetDecryptError,
  SignetHttpError,
  SignetIntegrityError,
} from './client.ts'
import { type CustodySecrets, loadCustody, saveCustody } from './custody.ts'
import { identityFromPkcs8, namespaceFor } from './identity.ts'
import { type Finding, scanModeFromEnv } from './secretscan.ts'

export type ClientFromCustodyOptions = {
  /**
   * Scan findings in `warn` mode. Without one the client warns on stderr via
   * console.warn; the MCP server passes a callback that stays off stdout
   * (the protocol channel).
   */
  onScanWarning?: (findings: Finding[]) => void
  /**
   * One-off operator notices, such as the outcome of a reconciled
   * interrupted re-key. The CLI and MCP server print these to stderr so
   * machine-readable stdout stays clean.
   */
  onNotice?: (message: string) => void
  /** Injectable fetch - the wire boundary, mocked in tests. */
  fetchFn?: typeof fetch
}

export type RekeyRecovery = {
  secrets: CustodySecrets
  status: 'none' | 'aborted' | 'completed'
  /** The recovered passphrase when status is 'completed' (never shown before). */
  passphrase?: string
}

/**
 * True when a failed probe means "this credential set does not match the
 * state the store holds": wrong key, wrong signer, or a key the server no
 * longer authorizes. Network and server errors are not mismatches - the
 * recovery must stop and leave custody untouched for those.
 */
function isStateMismatch(err: unknown): boolean {
  if (err instanceof SignetDecryptError || err instanceof SignetIntegrityError) return true
  return err instanceof SignetHttpError && (err.status === 401 || err.status === 403)
}

/**
 * Reconcile an interrupted re-key (SN-104) against the store.
 *
 * `signet rekey` saves the prepared re-key (new passphrase, successor key,
 * extended chain) in custody before it publishes, so the process can stop at
 * any point without losing either half. Probe with the ACTIVE secrets first:
 * if the old state still verifies, the publish never landed and the pending
 * record is dropped. Only when the old state no longer matches do we probe
 * with the pending successor - that probe presents the new chain at
 * /auth/verify, which retires the old key, so it must not run while the old
 * state still applies. If neither verifies, fail closed and leave custody
 * as it is.
 */
export async function resolvePendingRekey(
  secrets: CustodySecrets,
  opts: { url?: string; fetchFn?: typeof fetch } = {},
): Promise<RekeyRecovery> {
  const pending = secrets.pendingRekey
  if (!pending) return { secrets, status: 'none' }
  const url = opts.url ?? process.env.SIGNET_URL ?? DEFAULT_URL
  const ns = namespaceFor(secrets.genesisDid)
  const floor = secrets.manifestSeqs[ns] ?? 0

  const active = new SignetClient({
    url,
    fetchFn: opts.fetchFn,
    identity: identityFromPkcs8(Buffer.from(secrets.pkcs8, 'base64')),
    genesisDid: secrets.genesisDid,
    attestations: secrets.attestations,
    passphrase: secrets.passphrase,
    lastSeq: floor,
  })
  let oldSeq: number | null
  try {
    oldSeq = await active.probeManifestSeq()
  } catch (err) {
    if (!isStateMismatch(err)) {
      throw new Error(
        `signet: an interrupted re-key could not be checked; custody is unchanged (${(err as Error).message})`,
      )
    }
    // The store no longer matches the old credentials; check the pending ones.
    const next = new SignetClient({
      url,
      fetchFn: opts.fetchFn,
      identity: identityFromPkcs8(Buffer.from(pending.pkcs8, 'base64')),
      genesisDid: secrets.genesisDid,
      attestations: pending.attestations,
      passphrase: pending.passphrase,
      lastSeq: floor,
    })
    let newSeq: number | null
    try {
      newSeq = await next.probeManifestSeq()
    } catch (nextErr) {
      if (!isStateMismatch(nextErr)) {
        throw new Error(
          `signet: an interrupted re-key could not be checked; custody is unchanged (${(nextErr as Error).message})`,
        )
      }
      throw new Error(
        'signet: an interrupted re-key could not be resolved: neither the current custody nor the pending re-key verifies the remote signet. Custody is unchanged - inspect the store before retrying.',
      )
    }
    if (newSeq === null || newSeq <= floor) {
      throw new Error(
        'signet: an interrupted re-key did not find the re-keyed manifest in the store; custody is unchanged',
      )
    }
    const promoted: CustodySecrets = {
      ...secrets,
      passphrase: pending.passphrase,
      pkcs8: pending.pkcs8,
      attestations: pending.attestations,
      manifestSeqs: { ...secrets.manifestSeqs, [ns]: newSeq },
    }
    delete promoted.pendingRekey
    return { secrets: promoted, status: 'completed', passphrase: pending.passphrase }
  }

  // The old state still verifies, so the re-key never reached the store.
  const cleared: CustodySecrets = {
    ...secrets,
    manifestSeqs:
      oldSeq !== null && oldSeq > floor
        ? { ...secrets.manifestSeqs, [ns]: oldSeq }
        : secrets.manifestSeqs,
  }
  delete cleared.pendingRekey
  return { secrets: cleared, status: 'aborted' }
}

export async function clientFromCustody(
  opts: ClientFromCustodyOptions = {},
): Promise<{ client: SignetClient; secrets: CustodySecrets } | null> {
  let secrets = await loadCustody()
  if (!secrets) return null
  const url = process.env.SIGNET_URL ?? DEFAULT_URL
  const recovered = await resolvePendingRekey(secrets, { url, fetchFn: opts.fetchFn })
  if (recovered.status !== 'none') {
    secrets = recovered.secrets
    await saveCustody(secrets)
    if (recovered.status === 'completed') {
      opts.onNotice?.(
        'an interrupted re-key was completed: custody now holds the new passphrase and signing key\n' +
          `new passphrase (shown once - back it up now):\n\n  ${recovered.passphrase}\n\n` +
          'The old passphrase no longer decrypts the signet. Re-export now (`signet export <file>`) so backups and other devices carry the new secrets.',
      )
    } else {
      opts.onNotice?.(
        'an interrupted re-key was not published; the existing passphrase and signing key are unchanged',
      )
    }
  }
  const identity = identityFromPkcs8(Buffer.from(secrets.pkcs8, 'base64'))
  // SIGNET_PASSPHRASE overrides; otherwise the custody-held passphrase.
  // A blank/whitespace value is treated as unset: '' is not a passphrase,
  // and honoring it would derive keys from nothing.
  const envPassphrase = process.env.SIGNET_PASSPHRASE
  const passphrase =
    envPassphrase !== undefined && envPassphrase.trim() !== '' ? envPassphrase : secrets.passphrase
  const client = new SignetClient({
    url,
    identity,
    genesisDid: secrets.genesisDid,
    attestations: secrets.attestations,
    passphrase,
    scanMode: scanModeFromEnv(),
    lastSeq: secrets.manifestSeqs[namespaceFor(secrets.genesisDid)] ?? 0,
    onScanWarning: opts.onScanWarning,
    fetchFn: opts.fetchFn,
  })
  return { client, secrets }
}

/** Persist the manifest seq the client just verified/published (SN-041). */
export async function persistManifestSeq(
  client: SignetClient,
  secrets: CustodySecrets,
): Promise<void> {
  secrets.manifestSeqs[client.namespace] = client.manifestSeq
  await saveCustody(secrets)
}
