
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.

/**
 * SHRINCS — the stateful hash-based signature scheme (noble-style facade).
 *
 * This module is the stateful scheme only; its sibling
 * `@quip.network/hashsigs/sphincs-c` is the stateless few-time scheme
 * carried by the same keypair. Per-scheme modules each export an
 * unqualified `Signature` — alias at import when using both:
 * `import type { Signature as ShrincsSignature } from '.../shrincs'`.
 *
 * Sign ops are module-level free functions taking the keys HANDLE, never
 * raw secret bytes: the leaf counter lives inside the key, handles are
 * passed by reference and cannot be cloned or serialized, so there is
 * exactly one counter no matter how many functions the handle passes
 * through.
 *
 * Conventions match @noble/post-quantum (slh-dsa): `Uint8Array` in/out,
 * message first in sign ops, `verify(signature, message, publicKey)` —
 * signature first, key last. Signatures and public keys keep the Rust DTO
 * structure with every hex leaf converted to `Uint8Array`. Secret
 * material stays in wasm memory; `destroy()` zeroizes deterministically,
 * and `[Symbol.dispose]` is wired for `using`.
 *
 * This module is ESM-only and initializes the wasm at import time via
 * top-level await, so every exported function is synchronous after import.
 * Top-level await hard-blocks `require(esm)`; from CommonJS use
 * `import('@quip.network/hashsigs/shrincs')` inside an async function.
 *
 * Errors from the wasm layer propagate unwrapped; they are `Error`
 * instances carrying a `ShrincsErrorCode` on `error.code`
 * (e.g. ERR_SEED_TOO_SHORT, ERR_STATEFUL_LEAVES_EXHAUSTED,
 * ERR_HANDLE_DESTROYED).
 *
 * The full raw hex API (accounts, rotation, action contexts, message-hash
 * functions) stays reachable via the `raw` namespace export (here only;
 * sphincs-c stays minimal).
 */

import { bytesToHex } from "@noble/hashes/utils";
import type {
  ShrincsPublicKey,
  StatefulSignature,
} from "@quip.network/hashsigs-wasm";
import {
  fromBytesDeep,
  getInner,
  ShrincsKeys,
  toBytesDeep,
  wasm,
  type DeepBytes,
  type PublicKey,
  type ShrincsExportedSigningKey,
} from "./internal/keys";

export {
  ShrincsKeys,
  utils,
  type DeepBytes,
  type DeepHex,
  type PublicKey,
  type ShrincsExportedSigningKey,
} from "./internal/keys";

/** A stateful SHRINCS signature. */
export type Signature = DeepBytes<StatefulSignature>;

/**
 * Derive a SHRINCS keypair from `seed`. Deterministic: the seed IS the key
 * — supply >= 32 bytes of cryptographically secure entropy and wipe it
 * (`seed.fill(0)`) when done. `maxStatefulSignatures` must be in 1..=4096.
 * The same keypair also signs for the stateless sphincs-c scheme.
 * Throws ERR_SEED_TOO_SHORT / ERR_INVALID_INPUT.
 */
export function keygen(
  seed: Uint8Array,
  maxStatefulSignatures: number,
): ShrincsKeys {
  return new ShrincsKeys(
    wasm.shrincsKeygen(bytesToHex(seed), maxStatefulSignatures),
  );
}

/**
 * Restore a keypair from `ShrincsKeys.export()`, preserving the leaf
 * counter. Throws ERR_IMPORT_INVALID on version/consistency mismatch.
 */
export function importSigningKey(
  exported: ShrincsExportedSigningKey,
): ShrincsKeys {
  return new ShrincsKeys(wasm.shrincsImportSigningKey(exported));
}

/**
 * Stateful SHRINCS signature — the scheme's default path. Mutates `keys`:
 * consumes the next unused leaf (budget: maxStatefulSignatures) and
 * advances the counter. Takes the keys handle, never raw secret bytes.
 * Persist export() after each signature. Throws
 * ERR_STATEFUL_LEAVES_EXHAUSTED when the budget is spent.
 */
export function sign(
  message: Uint8Array,
  keys: ShrincsKeys,
): { signature: Signature; nextStatefulLeafIndex: number } {
  const result = getInner(keys).signStatefulRaw(bytesToHex(message));
  return {
    signature: toBytesDeep(result.signature) as Signature,
    nextStatefulLeafIndex: result.nextStatefulLeafIndex,
  };
}

/**
 * Stateful signature at an explicit leaf (`1..=maxStatefulSignatures`),
 * without advancing the counter. For chain-synchronized signing (use the
 * account's expected nextStatefulLeafIndex). Caller owns the leaf-reuse
 * invariant (reuse = key compromise). Throws ERR_LEAF_OUT_OF_RANGE.
 */
export function signAt(
  message: Uint8Array,
  keys: ShrincsKeys,
  leaf: number,
): Signature {
  return toBytesDeep(
    getInner(keys).signStatefulRawAt(bytesToHex(message), leaf),
  ) as Signature;
}

/**
 * Verifies a stateful SHRINCS signature. Pure; returns false for invalid
 * signatures, throws only on malformed input. The `publicKey` argument is
 * the trust anchor: its own commitment is used as the expected
 * commitment, so pin `publicKey` itself (or compare
 * `publicKey.publicKeyCommitment` against your stored value first).
 */
export function verify(
  signature: Signature,
  message: Uint8Array,
  publicKey: PublicKey,
): boolean {
  const pk = fromBytesDeep(publicKey) as ShrincsPublicKey;
  return wasm.shrincsVerifyStatefulRaw(
    pk.publicKeyCommitment,
    pk,
    bytesToHex(message),
    fromBytesDeep(signature) as StatefulSignature,
  );
}

/** Version of the loaded wasm module. */
export function version(): string {
  return wasm.version();
}

/**
 * The raw hex-string wasm API: accounts, rotation, action contexts,
 * message-hash functions, and everything else not (yet) wrapped here.
 */
export * as raw from "@quip.network/hashsigs-wasm";
