import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: { index: "src/index.ts" },
    format: ["cjs", "esm"],
    dts: true,
  },
  {
    // ESM-only: hashsigs-wasm has no CJS entry. `external` is load-bearing —
    // it keeps the wasm binary out of our dist and lets the consumer's
    // resolver honor hashsigs-wasm's `browser` condition.
    //
    // BOTH scheme entries live in this one config object ON PURPOSE:
    // esm code splitting extracts src/internal/keys.ts into a single
    // shared chunk. Splitting them into separate configs would inline a
    // copy of the boundary into each entry — two ShrincsKeys class
    // identities, so cross-module use (sphincs-c signing with keys from
    // /shrincs) would throw on #inner access at runtime and fail
    // nominally (#private) at the type level.
    //
    // sideEffects guard-rail: never add `"sideEffects": false` to
    // package.json without excluding these entries. Both initialize the
    // wasm at import time (top-level await), so the modules have a real
    // side effect — marking them side-effect-free would let bundlers drop
    // or reorder the init and break consumers.
    entry: { shrincs: "src/shrincs.ts", "sphincs-c": "src/sphincs-c.ts" },
    format: ["esm"],
    dts: true,
    external: ["@quip.network/hashsigs-wasm"],
  },
]);
