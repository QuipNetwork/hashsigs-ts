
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

// The stateless scheme has no keygen of its own — keys come from
// /shrincs (one keypair carries both schemes).

import { describe, expect, it } from "vitest";
import * as shrincs from "./shrincs";
import * as sphincsC from "./sphincs-c";

// Deterministic 32-byte test seed (do not use for real keys).
const SEED = new Uint8Array(32).fill(0xab);
const MESSAGE = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

/** Recursively assert no string leaf survived the DeepBytes conversion. */
function assertNoStringLeaves(value: unknown, path = "$"): void {
  if (typeof value === "string") {
    throw new Error(`string leaf at ${path}: ${value.slice(0, 32)}`);
  }
  if (value instanceof Uint8Array) return;
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertNoStringLeaves(v, `${path}[${i}]`));
  } else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      assertNoStringLeaves(v, `${path}.${k}`);
    }
  }
}

describe("sphincs-c (stateless scheme)", () => {
  it("sign -> verify round-trips with keys from shrincs.keygen", () => {
    using keys = shrincs.keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    const signature = sphincsC.sign(MESSAGE, keys);

    expect(sphincsC.verify(signature, MESSAGE, publicKey)).toBe(true);

    const tampered = MESSAGE.slice();
    tampered[0] ^= 0x01;
    expect(sphincsC.verify(signature, tampered, publicKey)).toBe(false);
  });

  it("returns byte leaves everywhere — no strings", () => {
    using keys = shrincs.keygen(SEED, 8);
    assertNoStringLeaves(sphincsC.sign(MESSAGE, keys));
  });

  it("consumes no stateful leaf", () => {
    using keys = shrincs.keygen(SEED, 8);
    expect(keys.nextStatefulLeafIndex).toBe(1);
    sphincsC.sign(MESSAGE, keys);
    sphincsC.sign(MESSAGE, keys);
    expect(keys.nextStatefulLeafIndex).toBe(1);
    expect(keys.remainingStatefulSignatures).toBe(8);
  });

  it("still signs after the stateful budget is exhausted", () => {
    using keys = shrincs.keygen(SEED, 1);
    const publicKey = keys.getPublicKey();
    shrincs.sign(MESSAGE, keys);
    expect(keys.remainingStatefulSignatures).toBe(0);

    const signature = sphincsC.sign(MESSAGE, keys);
    expect(sphincsC.verify(signature, MESSAGE, publicKey)).toBe(true);
  });

  it("rejects cross-scheme signatures with ERR_INVALID_INPUT", () => {
    // The plan expected `false`; actual wasm semantics: the DTO shapes
    // differ per scheme, so the wasm rejects the foreign shape with
    // ERR_INVALID_INPUT. Assert per actual semantics.
    using keys = shrincs.keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    const stateful = shrincs.sign(MESSAGE, keys).signature;
    const stateless = sphincsC.sign(MESSAGE, keys);

    try {
      // @ts-expect-error a stateful Signature is not a sphincs-c Signature
      sphincsC.verify(stateful, MESSAGE, publicKey);
      expect.unreachable("cross-scheme verify must throw");
    } catch (error) {
      expect((error as { code?: string }).code).toBe("ERR_INVALID_INPUT");
    }

    try {
      // @ts-expect-error a sphincs-c Signature is not a shrincs Signature
      shrincs.verify(stateless, MESSAGE, publicKey);
      expect.unreachable("cross-scheme verify must throw");
    } catch (error) {
      expect((error as { code?: string }).code).toBe("ERR_INVALID_INPUT");
    }
  });
});
