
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
 * SPHINCS+C — the stateless few-time hash-based signature scheme.
 *
 * SPHINCS+C is the stateless few-time scheme inside every SHRINCS
 * keypair; there is no separate sphincs-c key — pass your `ShrincsKeys`
 * from `@quip.network/hashsigs/shrincs` (used e.g. for recovery/rotation).
 * Signing here consumes no stateful leaves.
 *
 * NOT interoperable with FIPS-205 / SLH-DSA / @noble slh-dsa — the -C
 * component variants (FORS-C, WOTS-C) differ from the standard.
 *
 * Per-scheme modules each export an unqualified `Signature` — alias at
 * import when using both:
 * `import type { Signature as SphincsCSignature } from '.../sphincs-c'`.
 *
 * ESM-only, wasm initialized at import time via top-level await (shared
 * and cached — importing both subpaths loads one wasm instance). Errors
 * propagate unwrapped as `Error`s carrying a `ShrincsErrorCode` on
 * `error.code`.
 */

import { bytesToHex } from "@noble/hashes/utils";
import type {
  ShrincsPublicKey,
  StatelessSignature,
} from "@quip.network/hashsigs-wasm";
import {
  fromBytesDeep,
  getInner,
  toBytesDeep,
  wasm,
  type DeepBytes,
  type PublicKey,
  type ShrincsKeys,
} from "./internal/keys";

export { utils, type PublicKey, type ShrincsKeys } from "./internal/keys";

/** A stateless SPHINCS+C signature. */
export type Signature = DeepBytes<StatelessSignature>;

/**
 * Stateless (few-time) signature. Pure w.r.t. the key: consumes no
 * stateful leaf, mutates nothing, safe to retry. Takes the keys handle,
 * never raw secret bytes. Throws ERR_HANDLE_DESTROYED on a destroyed
 * handle.
 */
export function sign(message: Uint8Array, keys: ShrincsKeys): Signature {
  return toBytesDeep(
    getInner(keys).signStatelessRaw(bytesToHex(message)),
  ) as Signature;
}

/**
 * Verifies a stateless SPHINCS+C signature. Pure; returns false for
 * invalid signatures, throws only on malformed input. The `publicKey`
 * argument is the trust anchor: its own commitment is used as the
 * expected commitment, so pin `publicKey` itself (or compare
 * `publicKey.publicKeyCommitment` against your stored value first).
 */
export function verify(
  signature: Signature,
  message: Uint8Array,
  publicKey: PublicKey,
): boolean {
  const pk = fromBytesDeep(publicKey) as ShrincsPublicKey;
  return wasm.shrincsVerifyStatelessRaw(
    pk.publicKeyCommitment,
    pk,
    bytesToHex(message),
    fromBytesDeep(signature) as StatelessSignature,
  );
}
