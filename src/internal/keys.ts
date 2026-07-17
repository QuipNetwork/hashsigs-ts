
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
 * PRIVATE MODULE — the "hashsigs boundary".
 *
 * This module is the adaptation boundary over `@quip.network/hashsigs-wasm`.
 * The wasm's organization (single fused module, hex DTOs) is an
 * implementation detail — the public modules (`/shrincs`, `/sphincs-c`)
 * present the correct per-scheme API. Rust-side rework (Mehdi) should only
 * ever touch this file.
 *
 * Not in the package's exports map: sealed by omission. Both public
 * entries inline this module at build time (tsup bundles it; only the
 * wasm package itself is external), but `loadShrincsWasm()` caches its
 * result, so there is one wasm instance even if a consumer imports both
 * subpaths.
 */

import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import {
  loadShrincsWasm,
  type ShrincsExportedSigningKey,
  type ShrincsPublicKey,
  type ShrincsWasmModule,
} from "@quip.network/hashsigs-wasm";

export const wasm = await loadShrincsWasm();

// Not InstanceType<...WasmShrincsKeypair>: the class has a private
// constructor, which InstanceType's `new (...) => any` constraint rejects.
export type WasmKeypair = ReturnType<ShrincsWasmModule["shrincsKeygen"]>;

export type { ShrincsExportedSigningKey, ShrincsPublicKey };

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
// and bare hex on input. Re-audit on every wasm bump (the tests also
// assert no string leaf survives conversion at runtime).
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

export function toBytesDeep(value: unknown): unknown {
  if (typeof value === "string") return hexLeafToBytes(value);
  if (Array.isArray(value)) return value.map(toBytesDeep);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, toBytesDeep(v)]),
    );
  }
  return value;
}

export function fromBytesDeep(value: unknown): unknown {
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

// Module-internal accessor to the wasm handle, leaked from the class's
// static block so the per-scheme sign functions can reach #inner without
// exposing it (or any signing method) on the public surface.
export let getInner: (keys: ShrincsKeys) => WasmKeypair;

/**
 * Handle to a SHRINCS keypair living in wasm memory: lifecycle and state
 * only — signing goes through the module-level functions of the
 * per-scheme entry points (`/shrincs`, `/sphincs-c`). Obtain via
 * `keygen` or `importSigningKey` from `@quip.network/hashsigs/shrincs`;
 * release with `destroy()` or `using keys = keygen(...)`.
 */
export class ShrincsKeys {
  #inner: WasmKeypair;

  static {
    getInner = (keys) => keys.#inner;
  }

  /** @internal use `keygen` or `importSigningKey` */
  constructor(inner: WasmKeypair) {
    this.#inner = inner;
  }

  getPublicKey(): PublicKey {
    return toBytesDeep(this.#inner.publicKey()) as PublicKey;
  }

  /** Stateful signatures still available via `/shrincs` `sign`. */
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
   * into JS-managed memory. Restore with `importSigningKey` (never with
   * bare `keygen`, which resets the leaf counter).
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
