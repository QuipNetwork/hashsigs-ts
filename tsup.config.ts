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
    // sideEffects guard-rail: never add `"sideEffects": false` to
    // package.json without excluding this entry. The shrincs facade
    // initializes the wasm at import time (top-level await), so the module
    // has a real side effect — marking it side-effect-free would let
    // bundlers drop or reorder the init and break consumers.
    entry: { shrincs: "src/shrincs.ts" },
    format: ["esm"],
    dts: true,
    external: ["@quip.network/hashsigs-wasm"],
  },
]);
