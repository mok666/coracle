// Bridge to the coracle-wasm binary through its chunked mailbox ABI.
//
// The binary has zero imports (no WASI, no host functions): it can only compute on the
// bytes pushed into its mailbox. This is the same ABI Adapter 2's wasmtime host uses
// (`crates/coracle-local/src/wasm_facet.rs`), so both adapters run one artifact.

import {
  CORACLE_WASM_ABI_VERSION,
  type FacetEvalRequest,
  type FacetEvalResponse,
  type ParentCommand,
  type ParentResponse,
} from "./protocol";

interface GuestExports {
  coracle_abi_version(): number;
  coracle_facet_reset(): void;
  coracle_facet_push_chunk(chunk: bigint, len: number): void;
  coracle_facet_eval(): number;
  coracle_parent_eval(): number;
  coracle_facet_read_chunk(offset: number): bigint;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** One isolated instance of the coracle-wasm binary (its own linear memory). */
export class WasmGuest {
  private readonly exports: GuestExports;
  private readonly word = new DataView(new ArrayBuffer(8));

  constructor(module: WebAssembly.Module) {
    const imports = WebAssembly.Module.imports(module);
    if (imports.length !== 0) {
      throw new Error(`coracle_wasm.wasm must have 0 imports, found ${imports.length}`);
    }
    const instance = new WebAssembly.Instance(module, {});
    this.exports = instance.exports as unknown as GuestExports;
    const abi = this.exports.coracle_abi_version();
    if (abi !== CORACLE_WASM_ABI_VERSION) {
      throw new Error(`coracle_wasm.wasm ABI ${abi} is not supported`);
    }
  }

  /** Pushes `payload`, runs `evaluate`, and reads the staged response back. */
  private call(payload: Uint8Array, evaluate: () => number): Uint8Array {
    const ex = this.exports;
    ex.coracle_facet_reset();
    const bytes = new Uint8Array(this.word.buffer);
    for (let off = 0; off < payload.length; off += 8) {
      const len = Math.min(8, payload.length - off);
      bytes.fill(0);
      bytes.set(payload.subarray(off, off + len));
      ex.coracle_facet_push_chunk(this.word.getBigUint64(0, true), len);
    }
    const outLen = evaluate() >>> 0;
    const out = new Uint8Array(outLen);
    for (let off = 0; off < outLen; off += 8) {
      this.word.setBigUint64(0, BigInt.asUintN(64, ex.coracle_facet_read_chunk(off)), true);
      out.set(bytes.subarray(0, Math.min(8, outLen - off)), off);
    }
    return out;
  }

  /** Evaluates one Parent Supervisor command (Cluster DO). */
  parent(cmd: ParentCommand): ParentResponse {
    const out = this.call(encoder.encode(JSON.stringify(cmd)), () =>
      this.exports.coracle_parent_eval(),
    );
    return JSON.parse(decoder.decode(out)) as ParentResponse;
  }

  /** Evaluates one Child Facet guest request (Namespace Facet). */
  facet(req: FacetEvalRequest): FacetEvalResponse {
    const out = this.call(encoder.encode(JSON.stringify(req)), () =>
      this.exports.coracle_facet_eval(),
    );
    return JSON.parse(decoder.decode(out)) as FacetEvalResponse;
  }
}

/** Standard base64 of raw bytes (request bodies and header bytes). */
export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

/** Header values are ByteStrings: each char code is one byte. */
export function byteStringToBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    out[i] = s.charCodeAt(i) & 0xff;
  }
  return out;
}
