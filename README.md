# hashsigs-ts

Hash-based signatures implementation in TypeScript, featuring WOTS+ (Winternitz One-Time Signature Plus) and SHRINCS (wasm-backed, via a subpath export).

## License

SPDX-License-Identifier: AGPL-3.0-or-later  
Copyright (C) 2024 quip.network

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

## Installation

```bash
npm install @quip.network/hashsigs
```

## Usage

The package has three entry points — one per scheme:

```typescript
// WOTS+: pure TypeScript, synchronous. No wasm is loaded.
import { WOTSPlus } from '@quip.network/hashsigs';

// SHRINCS (stateful scheme): wasm-backed, synchronous after import.
import * as shrincs from '@quip.network/hashsigs/shrincs';

// SPHINCS+C (stateless few-time scheme): same keypair, no leaf consumed.
import * as sphincsC from '@quip.network/hashsigs/sphincs-c';
```

The wasm binary is only loaded (and only enters your bundle) if you import
the `/shrincs` or `/sphincs-c` subpaths; importing both loads it once.

Each scheme module exports its own unqualified `Signature` type — alias
them at import when using both:

```typescript
import type { Signature as ShrincsSignature } from '@quip.network/hashsigs/shrincs';
import type { Signature as SphincsCSignature } from '@quip.network/hashsigs/sphincs-c';
```

### SHRINCS and SPHINCS+C

One keypair carries both schemes: SHRINCS is the stateful default
(budgeted one-time leaves), and SPHINCS+C is the stateless few-time
scheme inside the same key, used e.g. for recovery/rotation flows —
there is no separate sphincs-c key and no `sphincsC.keygen`. Sign ops
are module-level and take the keys handle, never raw secret bytes.

> ⚠️ SPHINCS+C is NOT interoperable with FIPS-205 / SLH-DSA /
> @noble/post-quantum slh-dsa — the -C component variants (FORS-C,
> WOTS-C) differ from the standard.

```typescript
import * as shrincs from '@quip.network/hashsigs/shrincs';
import * as sphincsC from '@quip.network/hashsigs/sphincs-c';

const seed = crypto.getRandomValues(new Uint8Array(32));

// `using` destroys the key handle (zeroizes wasm memory) at scope exit;
// call keys.destroy() manually if you can't use `using`.
using keys = shrincs.keygen(seed, 64); // one keypair, both schemes
seed.fill(0); // the seed IS the key — wipe it once the handle exists

const publicKey = keys.getPublicKey();
const message = new TextEncoder().encode('hello');

// SHRINCS (stateful): consumes one leaf of the budget and advances the
// counter inside `keys`. Persist keys.export() (encrypted) after each
// signature, atomically, BEFORE releasing the signature — restoring from
// a stale export rewinds the counter and reuses a one-time leaf.
const { signature } = shrincs.sign(message, keys);
shrincs.verify(signature, message, publicKey); // true

// SPHINCS+C (stateless): no leaf consumed, mutates nothing, safe to
// retry — works even after the stateful budget is exhausted.
const recovery = sphincsC.sign(message, keys);
sphincsC.verify(recovery, message, publicKey); // true

// Transport/persist signatures and public keys as hex JSON:
const wire = JSON.stringify(shrincs.utils.toHexJson(signature));
const back = shrincs.utils.fromHexJson(JSON.parse(wire));
```

Signatures are per-scheme: passing a SHRINCS signature to
`sphincsC.verify` (or vice versa) is a compile-time type error, and at
runtime the wasm rejects the foreign shape with `ERR_INVALID_INPUT`.

#### Migrating from 0.2.0-rc.1

| rc.1                                    | rc.2                               |
| --------------------------------------- | ---------------------------------- |
| `shrincs.signStateless(msg, keys)`      | `sphincsC.sign(msg, keys)`         |
| `shrincs.verifyStateless(sig, msg, pk)` | `sphincsC.verify(sig, msg, pk)`    |
| `type StatelessSig` (from `/shrincs`)   | `type Signature` (from `/sphincs-c`) |
| everything else                         | unchanged                          |

Signing keys are handles into wasm memory, not byte arrays — stateful
signing mutates the leaf counter, and copyable secret bytes would invite
leaf reuse (which is key compromise). Handles pass by reference and
cannot be cloned or serialized, so there is exactly one counter no matter
how many functions the handle passes through. `keys.export()` returns the
versioned storage DTO for backup/migration: **it contains secret
material — store encrypted**, and restore with
`shrincs.importSigningKey(...)`, never by re-running `keygen`.

Everything not wrapped by the facade (accounts, rotation, action
contexts, message-hash functions, the hex-string API) remains available
under `shrincs.raw`.

### ESM-only note for `/shrincs` and `/sphincs-c`

The scheme subpaths are ESM-only; there is no CJS build, and their
top-level await means `require()` of them can never work. From a CommonJS
module, use a dynamic import inside an async function:

```typescript
async function main() {
  const shrincs = await import('@quip.network/hashsigs/shrincs');
  // ...
}
main();
```

## Development

### Setup

```bash
# Install dependencies
npm install
```

### Building

```bash
# Build once
npm run build

# Watch mode during development
npm run dev
```

### Testing

The project uses Vitest for testing with the following commands:

```bash
# Run tests once
npm test

# Run tests in watch mode
npm run test:watch

# Run tests with coverage
npm run coverage
```

### Code Coverage

The project maintains high code coverage standards with the following minimum thresholds:
- Functions: 80%
- Branches: 80%
- Statements: 80%

To view coverage reports:

1. Run the coverage command:
   ```bash
   npm run coverage
   ```

2. Coverage reports will be generated in multiple formats:
   - Console output (summary)
   - HTML report (in `./coverage/index.html`)
   - JSON report
   - LCOV report (for CI/CD integration)

## Repository

- GitHub: [https://github.com/quipnetwork/hashsigs-ts](https://github.com/quipnetwork/hashsigs-ts)

## Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

Please ensure all tests pass and coverage thresholds are met before submitting a PR.