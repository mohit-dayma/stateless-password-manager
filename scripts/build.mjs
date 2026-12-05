import { build } from "esbuild";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const root = process.cwd();
const distDir = path.join(root, "dist");
const iconsDir = path.join(distDir, "icons");

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(iconsDir, { recursive: true });

// Bundle popup, background service worker, and offscreen clipboard worker
await Promise.all([
  build({
    entryPoints: [path.join(root, "src/popup/popup.ts")],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["chrome114"],
    outfile: path.join(distDir, "popup.js"),
    minify: true,
  }),
  build({
    entryPoints: [path.join(root, "src/background/background.ts")],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["chrome114"],
    outfile: path.join(distDir, "background.js"),
    minify: true,
  }),
  build({
    entryPoints: [path.join(root, "src/offscreen/offscreen.ts")],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["chrome114"],
    outfile: path.join(distDir, "offscreen.js"),
    minify: true,
  }),
]);

// Copy static extension files
fs.copyFileSync(path.join(root, "manifest.json"), path.join(distDir, "manifest.json"));
fs.copyFileSync(path.join(root, "src/popup/popup.html"), path.join(distDir, "popup.html"));
fs.copyFileSync(path.join(root, "src/popup/popup.css"), path.join(distDir, "popup.css"));
fs.copyFileSync(path.join(root, "src/offscreen/offscreen.html"), path.join(distDir, "offscreen.html"));

// Minimal pure-Node PNG generator for crisp extension icons (16, 48, 128)
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function generateIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const cx = (size - 1) / 2;
  const cy = (size - 1) / 2;
  const r = size * 0.44;

  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // filter: None
    for (let x = 0; x < size; x++) {
      const px = rowStart + 1 + x * 4;
      const nx = (x - cx) / r;
      const ny = (y - cy) / r;
      // Rounded square mask
      const dist = Math.hypot(Math.max(Math.abs(nx) - 0.55, 0), Math.max(Math.abs(ny) - 0.55, 0));
      if (dist <= 0.45) {
        // Keyhole / lock glyph in white
        const inRing = Math.hypot(nx, ny + 0.14) <= 0.28 && Math.hypot(nx, ny + 0.14) >= 0.13;
        const inStem = Math.abs(nx) <= 0.1 && ny >= 0.05 && ny <= 0.42;
        if (inRing || inStem) {
          raw[px] = 255;
          raw[px + 1] = 255;
          raw[px + 2] = 255;
          raw[px + 3] = 255;
        } else {
          // Deep blue gradient
          const t = (y / size);
          raw[px] = Math.round(37 + (29 - 37) * t);
          raw[px + 1] = Math.round(99 + (78 - 99) * t);
          raw[px + 2] = Math.round(235 + (216 - 235) * t);
          raw[px + 3] = 255;
        }
      } else {
        raw[px] = 0;
        raw[px + 1] = 0;
        raw[px + 2] = 0;
        raw[px + 3] = 0;
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const idat = zlib.deflateSync(raw);
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

for (const size of [16, 48, 128]) {
  fs.writeFileSync(path.join(iconsDir, `icon${size}.png`), generateIconPng(size));
}

console.log("Built Chromium extension in dist/");
