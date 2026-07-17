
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

// Facade tests exercise the Node loader path only; the browser loader is
// the consumer bundler's job (guaranteed by `external` in tsup.config.ts).

import { describe, expect, it } from "vitest";
import {
  keygen,
  importSigningKey,
  raw,
  ShrincsKeys,
  utils,
  verifyStateful,
  verifyStateless,
  version,
} from "./shrincs";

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

describe("shrincs facade", () => {
  it("keygen -> signStateful -> verifyStateful round-trips", () => {
    using keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    expect(keys.nextStatefulLeafIndex).toBe(1);

    const { signature, nextStatefulLeafIndex } = keys.signStateful(MESSAGE);
    expect(nextStatefulLeafIndex).toBe(2);
    expect(keys.nextStatefulLeafIndex).toBe(2);

    expect(verifyStateful(signature, MESSAGE, publicKey)).toBe(true);

    const tampered = MESSAGE.slice();
    tampered[0] ^= 0x01;
    expect(verifyStateful(signature, tampered, publicKey)).toBe(false);
  });

  it("returns byte leaves everywhere — no strings", () => {
    using keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    expect(publicKey.publicKeyCommitment).toBeInstanceOf(Uint8Array);
    expect(publicKey.publicKeyCommitment.length).toBe(32);
    assertNoStringLeaves(publicKey);
    assertNoStringLeaves(keys.signStateful(MESSAGE).signature);
    assertNoStringLeaves(keys.signStateless(MESSAGE));
  });

  it("signStateless -> verifyStateless round-trips", () => {
    using keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    const signature = keys.signStateless(MESSAGE);

    expect(verifyStateless(signature, MESSAGE, publicKey)).toBe(true);

    const tampered = MESSAGE.slice();
    tampered[0] ^= 0x01;
    expect(verifyStateless(signature, tampered, publicKey)).toBe(false);
    // Stateless signing consumes no leaf.
    expect(keys.nextStatefulLeafIndex).toBe(1);
  });

  it("enforces the stateful budget and reports the error code", () => {
    using keys = keygen(SEED, 2);
    keys.signStateful(MESSAGE);
    keys.signStateful(MESSAGE);
    expect(keys.remainingStatefulSignatures).toBe(0);
    try {
      keys.signStateful(MESSAGE);
      expect.unreachable("third signStateful must throw");
    } catch (error) {
      expect((error as { code?: string }).code).toBe(
        "ERR_STATEFUL_LEAVES_EXHAUSTED",
      );
    }
  });

  it("signStatefulAt signs at an explicit leaf without advancing", () => {
    using keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    const signature = keys.signStatefulAt(MESSAGE, 5);
    expect(verifyStateful(signature, MESSAGE, publicKey)).toBe(true);
    expect(keys.nextStatefulLeafIndex).toBe(1);
  });

  it("export -> destroy -> importSigningKey preserves the leaf counter", () => {
    const keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    keys.signStateful(MESSAGE);
    const exported = keys.export();
    keys.destroy();
    expect(() => keys.signStateful(MESSAGE)).toThrowError();

    using restored = importSigningKey(exported);
    expect(restored).toBeInstanceOf(ShrincsKeys);
    expect(restored.nextStatefulLeafIndex).toBe(2);
    const { signature, nextStatefulLeafIndex } = restored.signStateful(MESSAGE);
    expect(nextStatefulLeafIndex).toBe(3);
    expect(verifyStateful(signature, MESSAGE, publicKey)).toBe(true);
  });

  it("utils hex-JSON round-trip is lossless", () => {
    using keys = keygen(SEED, 8);
    const publicKey = keys.getPublicKey();
    const hexJson = utils.toHexJson(publicKey);
    expect(typeof hexJson.publicKeyCommitment).toBe("string");
    // JSON-transportable for real: survives stringify/parse.
    const revived = utils.fromHexJson(
      JSON.parse(JSON.stringify(hexJson)) as typeof hexJson,
    );
    expect(revived).toEqual(publicKey);
  });

  it("exposes the raw wasm layer", async () => {
    const rawWasm = await raw.loadShrincsWasm();
    expect(rawWasm.version()).toBe(version());
  });

  it("facade and raw APIs derive identical keys from the same seed", async () => {
    using keys = keygen(SEED, 8);
    const rawWasm = await raw.loadShrincsWasm();
    const rawKeypair = rawWasm.shrincsKeygen(utils.bytesToHex(SEED), 8);
    try {
      expect(utils.toHexJson(keys.getPublicKey()).publicKeyCommitment).toBe(
        rawKeypair.publicKey().publicKeyCommitment,
      );
    } finally {
      rawKeypair.destroy();
    }
  });
});
