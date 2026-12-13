import { defineConfig } from "vitest/config";

// Plain Node unit tests of the shell's pure parts (the wasm bridge and protocol),
// against the real coracle-wasm binary.
export default defineConfig({
  test: {
    include: ["test/unit/**/*.test.ts"],
    environment: "node",
  },
});
