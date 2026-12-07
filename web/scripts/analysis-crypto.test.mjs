import { sha256 } from "@noble/hashes/sha2.js";
import ts from "typescript";

import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const source = await readFile(new URL("../src/lib/analysis-crypto.ts", import.meta.url), "utf8");
const code = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
function load(crypto) {
  const module = { exports: {} };
  vm.runInNewContext(code, {
    module,
    exports: module.exports,
    crypto,
    Uint8Array,
    ArrayBuffer,
    require: (name) => {
      assert.equal(name, "@noble/hashes/sha2.js");
      return { sha256 };
    },
  });
  return module.exports;
}

test("tailnet HTTP randomness remains cryptographic and UUID4-shaped", () => {
  const api = load({ getRandomValues: (bytes) => webcrypto.getRandomValues(bytes) });
  const values = new Set();
  for (let index = 0; index < 1000; index++) {
    const value = api.analysisUuid();
    assert.match(value, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    values.add(value);
  }
  assert.equal(values.size, 1000);
  assert.throws(() => load(undefined).analysisUuid());
});

test("native HTTPS and certificate-free private transport use identical SHA-256", async () => {
  for (const length of [0, 1, 55, 56, 63, 64, 65, 1000, 1024 * 1024]) {
    const bytes = Uint8Array.from({ length }, (_, index) => index % 251);
    const expected = createHash("sha256").update(bytes).digest("hex");
    assert.equal(await load(webcrypto).analysisDigest(bytes), expected);
    assert.equal(
      await load({ getRandomValues: (value) => webcrypto.getRandomValues(value) }).analysisDigest(bytes.buffer),
      expected,
    );
  }
});

test("digest admits only selected view bytes, not unrelated backing-buffer data", async () => {
  const buffer = new Uint8Array([99, 1, 2, 3, 88]);
  const selected = buffer.subarray(1, 4);
  const expected = createHash("sha256")
    .update(new Uint8Array([1, 2, 3]))
    .digest("hex");
  assert.equal(await load(webcrypto).analysisDigest(selected), expected);
  assert.equal(await load({}).analysisDigest(selected), expected);
});
