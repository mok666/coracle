import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Tests that run inside workerd (Miniflare) against the real Durable Objects, ctx.facets
// and DO SQLite: the on-demand alarm() contract.
export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc", environment: "e2e" },
    }),
  ],
  test: {
    include: ["test/workers/**/*.test.ts"],
  },
});
