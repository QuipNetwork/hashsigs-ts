import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    // Hash-based crypto in wasm is slow on small CI runners (keygen builds
    // whole trees; each sphincs-c test runs multiple sign/keygen ops and
    // took ~3.4-6.6s on saas-linux-small vs ~2s locally). vitest's 5s
    // default timeout is tuned for unit tests, not signature schemes.
    testTimeout: 30_000,
    coverage: {
      provider: 'v8', // Using V8 coverage provider
      enabled: true,
      reporter: [
        'text',       // Console output
        'text-summary', // Summary in console
        'json',       // JSON file output
        'html',       // HTML report
        'lcov',       // Standard coverage report format
      ],
      exclude: [
        'node_modules/**',
        'dist/**',
        '**/*.d.ts',
        'coverage/**',
        'vitest.config.ts',
      ],
      all: true,
    }
  }
})
