import ts from "typescript";

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const source = await readFile(new URL("../src/app/(main)/analysis/evidence-image.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } });
const { assertPrivatePngPreview } = await import(
  `data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`
);
function header(width = 1920, height = 1080) {
  const bytes = new Uint8Array(33);
  bytes.set([137, 80, 78, 71, 13, 10, 26, 10]);
  const view = new DataView(bytes.buffer);
  view.setUint32(8, 13);
  bytes.set([73, 72, 68, 82], 12);
  view.setUint32(16, width);
  view.setUint32(20, height);
  return bytes.buffer;
}
test("ordinary bounded PNG header passes admission, not complete decoding", () => {
  assert.doesNotThrow(() => assertPrivatePngPreview(header()));
  assert.doesNotThrow(() => assertPrivatePngPreview(header(8192, 2048)));
});
test("PNG dimension and pixel budgets apply independently", () => {
  for (const [width, height] of [
    [0, 1],
    [1, 0],
    [8193, 1],
    [1, 8193],
    [8192, 8192],
    [4097, 4096],
    [0xffffffff, 1],
  ]) {
    assert.throws(() => assertPrivatePngPreview(header(width, height)));
  }
});
test("truncated screenshot and mismatched format cannot be previewed", () => {
  for (let length = 0; length < 33; length++) assert.throws(() => assertPrivatePngPreview(header().slice(0, length)));
  for (const offset of [0, 7, 8, 11, 12, 15]) {
    const bytes = header();
    new Uint8Array(bytes)[offset] ^= 1;
    assert.throws(() => assertPrivatePngPreview(bytes));
  }
});
