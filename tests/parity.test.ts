/**
 * Client/server parity for the duplicated crypto helpers.
 *
 * `src/client/identity.ts` and `src/server/auth.ts` each carry their own copy
 * of base58btc decoding, did:key parsing, canonical JSON, and the attestation
 * hash. `manifestHash` is likewise implemented on both sides of the wire.
 * The copies are deliberate - the client must not depend on the server's
 * trust boundary - but a silent divergence breaks authentication or delta
 * sync with no single-module test noticing.
 *
 * Each test drives both copies with the same input and requires the same
 * output. The server copy is also pinned to spec/vectors/, so the two cannot
 * drift together away from the spec.
 */

import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { manifestHash as clientManifestHash } from '../src/client/client.ts'
import {
  AUTH_PREIMAGE_PREFIX,
  base58btc,
  buildRotationAttestation,
  attestationHash as clientAttestationHash,
  base58btcDecode as clientBase58Decode,
  canonicalJson as clientCanonicalJson,
  namespaceFor as clientNamespaceFor,
  publicKeyFromDid as clientPublicKeyFromDid,
  GENESIS_PREV_HASH,
  generateIdentity,
  signMessage,
} from '../src/client/identity.ts'
import {
  attestationHash as serverAttestationHash,
  base58btcDecode as serverBase58Decode,
  canonicalJson as serverCanonicalJson,
  publicKeyFromDid as serverPublicKeyFromDid,
  verifyDidSignature as serverVerifyDidSignature,
  verifyAttestationChain,
} from '../src/server/auth.ts'
import { namespaceForDid as serverNamespaceForDid } from '../src/server/namespace.ts'
import { manifestHash as serverManifestHash } from '../src/server/signet.ts'

const utf8 = (s: string) => new TextEncoder().encode(s)

const identityVector = JSON.parse(
  readFileSync(join(import.meta.dir, '../spec/vectors/identity.json'), 'utf8'),
) as { genesisDid: string; namespace: string; signMessage: string; signature: string }

const rotationVector = JSON.parse(
  readFileSync(join(import.meta.dir, '../spec/vectors/rotation.json'), 'utf8'),
) as {
  attestation: {
    genesisDid: string
    newDid: string
    seq: number
    prevHash: string
    sig: string
  }
  attestationHash: string
}

/** The DID body (after `z`) - the part both decoders take. */
const base58Body = (did: string) => did.slice('did:key:z'.length)

describe('canonicalJson parity', () => {
  test('sorts keys identically at every level', () => {
    const docs = [
      { b: 1, a: { d: [3, { z: 1, y: 2 }], c: 'x' } },
      { name: 'quote" backslash\\ newline\n unicode ✓', nested: [true, null] },
    ]
    for (const doc of docs) {
      expect(clientCanonicalJson(doc)).toBe(serverCanonicalJson(doc))
    }
  })
})

describe('base58btcDecode parity', () => {
  test('decodes did:key payloads, including leading zeros, to the same bytes', () => {
    const payloads = [
      base58Body(generateIdentity().did),
      base58btc(new Uint8Array([0, 0, 7, 255])).slice(1),
    ]
    for (const payload of payloads) {
      expect(Array.from(serverBase58Decode(payload)!)).toEqual(
        Array.from(clientBase58Decode(payload)!),
      )
    }
  })

  test('rejects the same invalid input', () => {
    for (const bad of ['0', 'l', 'z6Mk+']) {
      expect(clientBase58Decode(bad)).toBeNull()
      expect(serverBase58Decode(bad)).toBeNull()
    }
  })
})

describe('publicKeyFromDid parity', () => {
  test('extracts the same key, and rejects the same malformed DIDs', () => {
    const valid = generateIdentity().did
    const spki = (key: ReturnType<typeof clientPublicKeyFromDid>) =>
      key === null ? null : key.export({ format: 'der', type: 'spki' }).toString('base64')
    expect(spki(clientPublicKeyFromDid(valid))).toBe(spki(serverPublicKeyFromDid(valid)))

    const malformed = [
      'did:web:example.com',
      `${valid.slice(0, -1)}0`,
      // Valid base58, but the multicodec prefix is not Ed25519.
      `did:key:${base58btc(Buffer.concat([Buffer.from([0x12, 0x00]), Buffer.alloc(32, 1)]))}`,
    ]
    for (const did of malformed) {
      expect(clientPublicKeyFromDid(did)).toBeNull()
      expect(serverPublicKeyFromDid(did)).toBeNull()
    }
  })
})

describe('namespace parity', () => {
  test('client and server turn the same DID into the same namespace', () => {
    for (const did of [identityVector.genesisDid, generateIdentity().did]) {
      expect(clientNamespaceFor(did)).toBe(serverNamespaceForDid(did))
    }
    // Both copies must also reproduce the namespace published with the vector.
    expect(clientNamespaceFor(identityVector.genesisDid)).toBe(identityVector.namespace)
    expect(serverNamespaceForDid(identityVector.genesisDid)).toBe(identityVector.namespace)
  })
})

describe('manifestHash parity', () => {
  test('agrees on a populated map and on the empty base', () => {
    const hashes = {
      'memory/notes.md': `sha256:${'a'.repeat(64)}`,
      'sessions/s1/000001': `sha256:${'b'.repeat(64)}`,
    }
    expect(clientManifestHash(hashes)).toBe(serverManifestHash(hashes))
    expect(clientManifestHash({})).toBe(serverManifestHash({}))
  })
})

describe('signature interop', () => {
  test('a client-signed auth preimage verifies with the server copy', () => {
    const id = generateIdentity()
    const preimage = `${AUTH_PREIMAGE_PREFIX}nonce-parity`
    const sig = signMessage(id.privateKey, preimage)
    expect(serverVerifyDidSignature(id.did, utf8(preimage), sig)).toBe(true)
  })

  test('a client-signed manifest verifies under the server canonicalization', () => {
    const id = generateIdentity()
    const manifest = {
      seq: 4,
      specVersion: 'signet-spec/0.1',
      genesisDid: id.did,
      entries: { 'memory/a.md': `sha256:${'c'.repeat(64)}` },
      tombstones: { 'config/old.json': 3 },
    }
    const sig = signMessage(id.privateKey, clientCanonicalJson(manifest))
    expect(serverVerifyDidSignature(id.did, utf8(serverCanonicalJson(manifest)), sig)).toBe(true)
  })

  test('the server verifies a client-built rotation chain', () => {
    const genesis = generateIdentity()
    const second = generateIdentity()
    const third = generateIdentity()
    const first = buildRotationAttestation({
      genesisDid: genesis.did,
      signer: genesis.privateKey,
      newDid: second.did,
      seq: 1,
      prevHash: GENESIS_PREV_HASH,
    })
    // The link hash comes from the other copy: if the two implementations
    // differ, the second attestation is signed over the wrong bytes.
    const next = buildRotationAttestation({
      genesisDid: genesis.did,
      signer: second.privateKey,
      newDid: third.did,
      seq: 2,
      prevHash: serverAttestationHash(first),
    })
    expect(serverAttestationHash(first)).toBe(clientAttestationHash(first))
    expect(verifyAttestationChain(genesis.did, [first, next])).toBe(third.did)
  })
})

describe('spec vector parity', () => {
  test('the server copy matches the published identity and rotation vectors', () => {
    expect(
      serverVerifyDidSignature(
        identityVector.genesisDid,
        utf8(identityVector.signMessage),
        identityVector.signature,
      ),
    ).toBe(true)
    expect(serverAttestationHash(rotationVector.attestation)).toBe(rotationVector.attestationHash)
  })
})
