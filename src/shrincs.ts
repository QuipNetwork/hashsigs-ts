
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
 * Noble-style SHRINCS facade over `@quip.network/hashsigs-wasm`.
 *
 * Naming convention: unqualified `sign`/`verify` are the STATEFUL path —
 * the scheme's native mode; the sphincs-style few-time ops carry the
 * `Stateless` qualifier. Sign ops are module-level free functions taking
 * the keys HANDLE, never raw secret bytes: the leaf counter lives inside
 * the key, handles are passed by reference and cannot be cloned or
 * serialized, so there is exactly one counter no matter how many
 * functions the handle passes through — `sign(msg, keys)` mutates the
 * same wasm-side counter a method form would.
 *
 * Conventions otherwise match @noble/post-quantum (slh-dsa): `Uint8Array`
 * in/out, message first in sign ops, `verify*(signature, message,
 * publicKey)` — signature first, key last. Signatures and public keys
 * keep the Rust DTO structure with every hex leaf converted to
 * `Uint8Array` (SHRINCS has no canonical flat byte layout; if hashsigs-rs
 * ever defines one, encode()/decode() get added here). Secret material
 * stays in wasm memory; `destroy()` zeroizes deterministically, and
 * `[Symbol.dispose]` is wired for `using`.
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
 * functions) stays reachable via the `raw` namespace export.
 */

import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import {
  loadShrincsWasm,
  type ShrincsExportedSigningKey,
  type ShrincsPublicKey,
  type ShrincsWasmModule,
  type StatefulSignature,
  type StatelessSignature,
} from "@quip.network/hashsigs-wasm";

const wasm = await loadShrincsWasm();

// Not InstanceType<...WasmShrincsKeypair>: the class has a private
// constructor, which InstanceType's `new (...) => any` constraint rejects.
type WasmKeypair = ReturnType<ShrincsWasmModule["shrincsKeygen"]>;

/**
 * Maps every hex-string leaf of a wasm DTO to `Uint8Array`, preserving
 * structure. Numbers/booleans pass through untouched.
 */
export type DeepBytes<T> = T extends string
  ? Uint8Array
  : T extends Uint8Array
    ? T
    : T extends readonly (infer U)[]
      ? DeepBytes<U>[]
      : T extends object
        ? { [K in keyof T]: DeepBytes<T[K]> }
        : T;

/** Inverse of {@link DeepBytes}: every `Uint8Array` leaf back to hex. */
export type DeepHex<T> = T extends Uint8Array
  ? string
  : T extends readonly (infer U)[]
    ? DeepHex<U>[]
    : T extends object
      ? { [K in keyof T]: DeepHex<T[K]> }
      : T;

// Pre-implementation audit (2026-07-16, hashsigs-wasm 0.2.0-rc1): every
// string leaf reachable from ShrincsPublicKey, StatefulSignature and
// StatelessSignature (incl. nested ForsSignature/ForsEntry/WotsCSignature/
// HypertreeLayerSignature) is a Rust byte array serialized as
// 0x-prefixed lowercase hex — seeds, roots, randomizers, chain/auth-path
// nodes, hashes, commitments. There are no enum-ish or label string
// fields, so generic recursion is safe. The wasm accepts both prefixed
// and bare hex on input. Re-audit on every wasm bump (shrincs.test.ts
// also asserts no string leaf survives conversion at runtime).
function hexLeafToBytes(hex: string): Uint8Array {
  return hexToBytes(
    hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex,
  );
}

// Emit the wasm's native 0x-prefixed shape so toHexJson output is
// interchangeable with raw-layer values.
function bytesLeafToHex(bytes: Uint8Array): string {
  return `0x${bytesToHex(bytes)}`;
}

function toBytesDeep(value: unknown): unknown {
  if (typeof value === "string") return hexLeafToBytes(value);
  if (Array.isArray(value)) return value.map(toBytesDeep);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, toBytesDeep(v)]),
    );
  }
  return value;
}

function fromBytesDeep(value: unknown): unknown {
  if (value instanceof Uint8Array) return bytesLeafToHex(value);
  if (Array.isArray(value)) return value.map(fromBytesDeep);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, fromBytesDeep(v)]),
    );
  }
  return value;
}

export type PublicKey = DeepBytes<ShrincsPublicKey>;
/** A stateful SHRINCS signature — the scheme's default mode. */
export type Signature = DeepBytes<StatefulSignature>;
export type StatelessSig = DeepBytes<StatelessSignature>;
export type { ShrincsExportedSigningKey };

// Module-internal accessor to the wasm handle, leaked from the class's
// static block so the sign/verify free functions can reach #inner without
// exposing it (or any signing method) on the public surface.
let getInner: (keys: ShrincsKeys) => WasmKeypair;

/**
 * Handle to a SHRINCS keypair living in wasm memory: lifecycle and state
 * only — signing goes through the module-level {@link sign} /
 * {@link signAt} / {@link signStateless}. Obtain via {@link keygen} or
 * {@link importSigningKey}; release with `destroy()` or
 * `using keys = keygen(...)`.
 */
export class ShrincsKeys {
  #inner: WasmKeypair;

  static {
    getInner = (keys) => keys.#inner;
  }

  /** @internal use {@link keygen} or {@link importSigningKey} */
  constructor(inner: WasmKeypair) {
    this.#inner = inner;
  }

  getPublicKey(): PublicKey {
    return toBytesDeep(this.#inner.publicKey()) as PublicKey;
  }

  /** Stateful signatures still available via {@link sign}. */
  get remainingStatefulSignatures(): number {
    return this.#inner.remainingStatefulSignatures;
  }

  /** Next monotonic stateful leaf index (non-secret). */
  get nextStatefulLeafIndex(): number {
    return this.#inner.nextStatefulLeafIndex;
  }

  /** Stateful signature budget fixed at keygen. */
  get maxStatefulSignatures(): number {
    return this.#inner.maxStatefulSignatures;
  }

  /**
   * Serialize the full signing key as the opaque, versioned hex DTO.
   * ⚠️ SECRET — anyone holding it can sign; store encrypted. Strings are
   * not wipeable, so this is one of the places secret material crosses
   * into JS-managed memory. Restore with {@link importSigningKey} (never
   * with bare {@link keygen}, which resets the leaf counter).
   */
  export(): ShrincsExportedSigningKey {
    return this.#inner.exportSigningKeyUnsafe();
  }

  /**
   * Best-effort explicit wipe of the in-memory signing state; permanently
   * invalidates this handle (subsequent calls throw ERR_HANDLE_DESTROYED).
   */
  destroy(): void {
    this.#inner.destroy();
  }

  [Symbol.dispose](): void {
    this.destroy();
  }
}

/**
 * Derive a SHRINCS keypair from `seed`. Deterministic: the seed IS the key
 * — supply >= 32 bytes of cryptographically secure entropy and wipe it
 * (`seed.fill(0)`) when done. `maxStatefulSignatures` must be in 1..=4096.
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
 * Restore a keypair from {@link ShrincsKeys.export}, preserving the leaf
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
 * Stateless (SPHINCS-style few-time) signature — the explicit opt-in
 * path; no leaf consumed. Pure w.r.t. the key: safe to retry. Used for
 * recovery/rotation flows.
 */
export function signStateless(
  message: Uint8Array,
  keys: ShrincsKeys,
): StatelessSig {
  return toBytesDeep(
    getInner(keys).signStatelessRaw(bytesToHex(message)),
  ) as StatelessSig;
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

/**
 * Verifies a stateless SHRINCS signature. Pure. Same trust model as
 * {@link verify}.
 */
export function verifyStateless(
  signature: StatelessSig,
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

/** Version of the loaded wasm module. */
export function version(): string {
  return wasm.version();
}

function toHexJson<T>(value: T): DeepHex<T> {
  return fromBytesDeep(value) as DeepHex<T>;
}

function fromHexJson<T>(value: T): DeepBytes<T> {
  return toBytesDeep(value) as DeepBytes<T>;
}

/**
 * Above-and-beyond-the-base-layer helpers: noble's bare-hex codecs plus
 * JSON-transport converters. `toHexJson` turns a byte DTO back into the
 * wasm's native 0x-prefixed hex shape (interchangeable with raw-layer
 * values); `fromHexJson` is the inverse and accepts bare or 0x-prefixed
 * hex leaves.
 */
export const utils = { bytesToHex, hexToBytes, toHexJson, fromHexJson };

/**
 * The raw hex-string wasm API: accounts, rotation, action contexts,
 * message-hash functions, and everything else not (yet) wrapped here.
 */
export * as raw from "@quip.network/hashsigs-wasm";
