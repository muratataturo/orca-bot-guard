import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const outPath = path.resolve(__dirname, '..', 'icon.png')

const W = 128
const H = 128

// CRC32 table
const crcTable = new Uint32Array(256)
for (let i = 0; i < 256; i++) {
  let c = i
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
  }
  crcTable[i] = c >>> 0
}

function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

function chunk(type, data) {
  const len = Buffer.alloc(4)
  len.writeUInt32BE(data.length, 0)
  const typeBuf = Buffer.from(type, 'ascii')
  const crcBuf = Buffer.alloc(4)
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0)
  return Buffer.concat([len, typeBuf, data, crcBuf])
}

function roundedRectDist(x, y, cx, cy, hw, hh, r) {
  const dx = Math.abs(x - cx) - (hw - r)
  const dy = Math.abs(y - cy) - (hh - r)
  const ox = Math.max(dx, 0)
  const oy = Math.max(dy, 0)
  return Math.hypot(ox, oy) + Math.min(Math.max(dx, dy), 0) - r
}

// Signed distance to a shield centered at (64, 66)
function insideShield(x, y, scale = 1) {
  const nx = (x - 64) / scale
  const ny = (y - 64) / scale
  if (ny < -38 || ny > 40) return -1
  let halfWidth
  if (ny <= -22) {
    // gentle curved top crown
    halfWidth = 34 * (1 - 0.12 * Math.pow((ny + 22) / 16, 2))
    const crownY = -36 + 5 * Math.pow(nx / 34, 2)
    if (ny < crownY) return -1
  } else if (ny <= 6) {
    halfWidth = 34 - ((ny + 22) / 28) * 3
  } else {
    const t = (ny - 6) / 34
    halfWidth = Math.max(0, 31 * (1 - t * t * 0.92 - 0.08 * t))
  }
  return halfWidth - Math.abs(nx)
}

// Distance to checkmark line segments
function distToSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax
  const vy = by - ay
  const wx = px - ax
  const wy = py - ay
  const c1 = vx * wx + vy * wy
  if (c1 <= 0) return Math.hypot(px - ax, py - ay)
  const c2 = vx * vx + vy * vy
  if (c2 <= c1) return Math.hypot(px - bx, py - by)
  const b = c1 / c2
  return Math.hypot(px - (ax + b * vx), py - (ay + b * vy))
}

const raw = Buffer.alloc(H * (1 + W * 4))

for (let y = 0; y < H; y++) {
  const rowStart = y * (1 + W * 4)
  raw[rowStart] = 0 // filter: None
  for (let x = 0; x < W; x++) {
    const px = rowStart + 1 + x * 4
    // Background rounded square
    const dBg = roundedRectDist(x + 0.5, y + 0.5, 64, 64, 60, 60, 26)
    if (dBg > 1) {
      raw[px] = 0
      raw[px + 1] = 0
      raw[px + 2] = 0
      raw[px + 3] = 0
      continue
    }
    const bgAlpha = Math.max(0, Math.min(1, 1 - dBg))

    // Deep slate gradient background
    const g = (x + y) / (W + H)
    let r = 11 + g * 8
    let gr = 18 + g * 18
    let b = 28 + g * 24

    // Subtle radial emerald glow behind shield
    const glow = Math.max(0, 1 - Math.hypot(x - 64, y - 62) / 56)
    r += glow * 4
    gr += glow * 34
    b += glow * 26

    // Outer shield border
    const sdOuter = insideShield(x + 0.5, y + 0.5, 1.0)
    const sdInner = insideShield(x + 0.5, y + 0.5, 0.86)
    if (sdOuter >= -0.8) {
      const outerMix = Math.max(0, Math.min(1, (sdOuter + 0.8) / 1.4))
      // Emerald gradient
      const sg = Math.max(0, Math.min(1, (y - 24) / 80))
      const sr = 16 + sg * 4
      const sgr = 185 - sg * 40
      const sb = 129 - sg * 24
      r = r * (1 - outerMix) + sr * outerMix
      gr = gr * (1 - outerMix) + sgr * outerMix
      b = b * (1 - outerMix) + sb * outerMix
    }

    if (sdInner >= -0.8) {
      const innerMix = Math.max(0, Math.min(1, (sdInner + 0.8) / 1.4))
      const ir = 12
      const igr = 38 + (1 - y / H) * 18
      const ib = 34 + (1 - y / H) * 16
      r = r * (1 - innerMix) + ir * innerMix
      gr = gr * (1 - innerMix) + igr * innerMix
      b = b * (1 - innerMix) + ib * innerMix
    }

    // Checkmark inside shield
    const d1 = distToSegment(x + 0.5, y + 0.5, 49, 64, 60, 75)
    const d2 = distToSegment(x + 0.5, y + 0.5, 60, 75, 81, 52)
    const dCheck = Math.min(d1, d2)
    if (dCheck < 5.6) {
      const cm = Math.max(0, Math.min(1, (5.6 - dCheck) / 1.3))
      r = r * (1 - cm) + 236 * cm
      gr = gr * (1 - cm) + 253 * cm
      b = b * (1 - cm) + 245 * cm
    }

    // Subtle crisp border on icon tile
    if (dBg > -2.0 && dBg < 0.5) {
      const bm = Math.max(0, Math.min(1, 1 - Math.abs(dBg + 0.75) / 1.25)) * 0.35
      r = r * (1 - bm) + 52 * bm
      gr = gr * (1 - bm) + 211 * bm
      b = b * (1 - bm) + 153 * bm
    }

    raw[px] = Math.round(Math.max(0, Math.min(255, r)))
    raw[px + 1] = Math.round(Math.max(0, Math.min(255, gr)))
    raw[px + 2] = Math.round(Math.max(0, Math.min(255, b)))
    raw[px + 3] = Math.round(Math.max(0, Math.min(255, bgAlpha * 255)))
  }
}

const ihdr = Buffer.alloc(13)
ihdr.writeUInt32BE(W, 0)
ihdr.writeUInt32BE(H, 4)
ihdr[8] = 8 // bit depth
ihdr[9] = 6 // color type: RGBA
ihdr[10] = 0 // compression
ihdr[11] = 0 // filter
ihdr[12] = 0 // interlace

const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
const png = Buffer.concat([
  signature,
  chunk('IHDR', ihdr),
  chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
  chunk('IEND', Buffer.alloc(0))
])

fs.writeFileSync(outPath, png)
console.log(`Generated ${outPath} (${png.length} bytes, ${W}x${H})`)
