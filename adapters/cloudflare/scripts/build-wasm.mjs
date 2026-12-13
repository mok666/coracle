// Builds the vendor-neutral coracle-wasm binary (the same artifact Adapter 2 loads into
// wasmtime) and copies it next to the Worker sources for Wrangler to bundle.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..", "..");
const args = ["build", "--target", "wasm32-unknown-unknown", "-p", "coracle-wasm", "--release"];
const toolchain = process.env.CORACLE_CARGO_TOOLCHAIN;
execFileSync("cargo", toolchain ? [`+${toolchain}`, ...args] : args, {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env, CARGO_TARGET_DIR: join(root, "target") },
});
const out = join(here, "..", "build");
mkdirSync(out, { recursive: true });
copyFileSync(
  join(root, "target", "wasm32-unknown-unknown", "release", "coracle_wasm.wasm"),
  join(out, "coracle_wasm.wasm"),
);
console.log("copied coracle_wasm.wasm to build/");
