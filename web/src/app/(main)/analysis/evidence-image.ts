// Browser preview admission only, not a complete PNG validator or safety proof.
// Original private evidence remains available through the bounded evidence API.
export function assertPrivatePngPreview(bytes: ArrayBuffer): void {
  if (bytes.byteLength < 33) throw new Error("Private PNG header is incomplete.");
  const header = new Uint8Array(bytes, 0, 8);
  if (Array.from(header).join(",") !== "137,80,78,71,13,10,26,10")
    throw new Error("Private screenshot is not PNG evidence.");
  const png = new DataView(bytes);
  const tag = new Uint8Array(bytes, 12, 4);
  const width = png.getUint32(16);
  const height = png.getUint32(20);
  if (
    png.getUint32(8) !== 13 ||
    Array.from(tag).join(",") !== "73,72,68,82" ||
    width < 1 ||
    height < 1 ||
    width > 8192 ||
    height > 8192 ||
    width * height > 16_777_216
  ) {
    throw new Error(
      "Private PNG dimensions exceed the browser preview policy; use the private evidence API for the original.",
    );
  }
}
